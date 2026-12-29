# CESR — Curated Spec Reference

> Implementation-focused reference for the **Composable Event Streaming Representation** (CESR) specification.

**Upstream:** https://github.com/trustoverip/kswg-cesr-specification ([spec body](https://github.com/trustoverip/kswg-cesr-specification/blob/main/spec/spec-body.md))

This codebase reads and writes **both CESR v1 and v2**. KERI/ACDC events default to v1. A stream selects the version with a genus code (`-_AAABAA` = v1, `-_AAACAA` = v2) or with the version string of a message; without either it is v1.

## 1. Where things live

| Concern | File(s) |
| --- | --- |
| Code tables and groups | `src/cesr/tables/` |
| The messages of a stream of any version | `src/cesr/parse.ts` |
| A message: a body and its groups | `src/cesr/message.ts` |
| The frames of complete input of one version | `src/cesr/decoder.ts`, `src/cesr/encoder.ts` |
| Reading frames and messages, shared by `parse` and `Decoder` | `src/cesr/reader.ts` |
| One primitive to and from text | `src/cesr/primitive.ts` |
| Types of the structure | `src/cesr/frames.ts` |
| Version string | `src/cesr/version-string.ts` |
| What the attachments of a message mean | `src/core/messages/parse.ts`, `src/core/messages/encode.ts` |

## 2. What CESR is

A self-describing, **dual-domain** encoding for cryptographic primitives and structured streams.

- **Text ('T') domain:** Base64URL chars. Inspectable, copy-pasteable.
- **Binary ('B') domain:** raw bytes. Compact.

Every primitive carries a stable type code as a prefix.

### Composability

Concatenating individually-encoded primitives equals encoding their concatenation as a whole — in both domains. Streams round-trip T ↔ B losslessly without re-padding. To make this work the encoding aligns to **24-bit boundaries** (LCM of 6-bit chars and 8-bit bytes): T-domain primitives are multiples of 4 chars, B-domain multiples of 3 bytes. Pads are pre-pended (zero bytes / extra code chars), never appended.

Pad size: `ps = (3 - (N mod 3)) mod 3`, `N` = raw length.

## 3. Code-table selectors

The first T-domain character (or first 3 bits — a **tritet** — in B-domain) selects the table:

| Selector | Table |
| --- | --- |
| `A`–`Z`, `a`–`z` | 1-char fixed-size codes |
| `0` | 2-char fixed-size codes |
| `1`, `2`, `3` | Large fixed-size — 4-char code, 0/1/2 lead bytes |
| `4`, `5`, `6` | Small variable-size — 2-char code, 2-char size, 0/1/2 lead bytes |
| `7`, `8`, `9` | Large variable-size — 4-char code, 4-char size, 0/1/2 lead bytes |
| `-` | Count code (group framing) |
| `_` | Op code (reserved) |

Min code length follows pad size: pad 0 → 4 chars, pad 1 → 1 char, pad 2 → 2 chars. Lead bytes pad raw values that aren't a multiple of 3 bytes.

## 4. Cold-start tritet table

| Tritet | Format | First T-domain char |
| :-: | --- | :-: |
| `0b000` | Annotated 'T' (whitespace) | (whitespace) |
| `0b001` | CESR 'T' Count Code | `-` |
| `0b010` | CESR 'T' Op Code | `_` |
| `0b011` | JSON map | `{` |
| `0b100` | MGPK FixMap | — |
| `0b101` | CBOR map (Major Type 5) | — |
| `0b110` | MGPK Map16 / Map32 | — |
| `0b111` | CESR 'B' Count or Op Code | — |

`src/cesr/reader.ts` reads count codes in both domains, and JSON. It throws on the others.

For JSON / CBOR / MGPK messages the `v` (version string) field carries protocol genus, version, and body length. For CESR groups, the count code declares the quadlet/triplet count.

## 5. Count codes

Count codes are non-primitive — they declare how many quadlets (T) / triplets (B) follow.

| Form | Format | Range |
| --- | --- | --- |
| Small | `-[A-Z,a-z]##` | 0–4,095 (1-char selector + 2-char count) |
| Large | `--[A-Z,a-z]#####` | 0–1,073,741,823 (1-char selector + 5-char count) |

Common groups for KERI/ACDC streams:

| Code | Group |
| --- | --- |
| `-A##` | Generic pipeline group |
| `-B##` | Message + attachments group |
| `--A#####` | Generic pipeline, large variant |
| `-_AAABAA` | Genus header — KERI/ACDC v1 |
| `-_AAACAA` | Genus header — KERI/ACDC v2 |

The codes of the attachment groups differ per version, see `keri-acdc-v1.ts` and `keri-acdc-v2.ts` in `src/cesr/tables/`.

## 6. Indexed codes (signatures)

Signatures attach with an **index** identifying which key in `k` they signed for, and an **ondex** (other index), the position of the same key in the next keys `n` of the prior event. A code without ondex characters uses the index for both, unless it is for current keys only (`Crt`).

| Selector | Index chars | Ondex chars | Code chars | Format |
| :-: | :-: | :-: | :-: | --- |
| `A`–`Z`,`a`–`z` | 1 | 0 | 2 | `$#&&` |
| `0` | 1 | 1 | 4 | `0$##&&&&` |
| `2` | 2 | 2 | 6 | `2$####&&&&` |
| `3` | 3 | 3 | 8 | `3$######&&&&` |

Legend: `$` = type, `#` = index/ondex chars, `&` = value chars.

## 7. Stream parsing

```
loop:
  peek first char
  case '{'    → parse JSON message; read `v` for size; look for trailing -A/-B group
  case '-'    → parse count code; descend into group of `count` quadlets
  case '_'    → op code (reserved)
  case ws     → skip
  // CBOR / MGPK paths similar but via tritet on raw bytes
```

Tritets only apply at the top level, which is also the only place JSON, CBOR and MGPK may be interleaved. Inside a group everything is in the domain of its count code, and a non-native serialization must be wrapped as a CESR primitive.

## 8. Our tables

`src/cesr/tables/` describes CESR as data. `table.ts` documents the format.

| File | Content | Source |
| --- | --- | --- |
| `primitives.ts` | A table for each kind of primitive: `keys`, `digests`, `numbers`, … | Spec (`7a6adca6`), split as in KERIpy |
| `indexed-signatures.ts` | Indexed signatures, whose codes are separate from those of primitives | Spec (`7a6adca6`) |
| `keri-acdc-v1.ts` | v1 groups | KERIpy 1.3.6. The spec has no v1 table |
| `keri-acdc-v2.ts` | v2 groups | Spec (`7a6adca6`) |

The field of a group refers to the table with the codes it accepts, and the table says what type the values have. The selectors of section 3 are not in the tables, since each code has its own lead and soft part; `tables.test.ts` checks that the codes follow them. Both versions share the tables of primitives. A code is in one table, with two exceptions: `identifiers` is `keys` and `digests` together, and `0A` is both a salt and a number.

The **genus** names a set of code tables, and its version is the version of those tables. `AAA` is the spec's code for the KERI/ACDC protocol stack, which shares one set. The **protocol** and version in a version string (`KERI`, `ACDC`) say how to interpret a message body instead. One stream can hold messages of both protocols under the same genus.

| Version string | Format | Example |
| --- | --- | --- |
| v1 | protocol, version, kind, size | `KERI10JSON000180_` |
| v2 | protocol, version, **genus version**, kind, size | `KERICAACAAJSONAAGA.` |

KERIpy 1.x writes v2 without the genus version (`KERICAAJSONAAGA.`). That form is not supported.

v1 counts _items_ in most groups, so their length is only known by reading them. v2 always counts quadlets.

KERIpy releases disagree on two things:

| KERIpy | Large groups | Genus code |
| --- | --- | --- |
| 1.3.x | `-0X` | `--AAA` |
| 2.x development releases, and the spec | `--X` | `-_AAA` |

- **Genus code:** only `-_AAA` is read. A stream without one is version 1, as in every 1.x stream. KERIpy 2.x reads CESR 2 unless told otherwise, so a 2.x peer has to be configured for version 1.
- **Large groups:** only groups that count quadlets have a large form. In version 1 both `-0X` and `--X` are read, which is unambiguous now that `--` is not a genus code. Only `-0X` is written, because that is what a stable KERIpy reads. KERIpy 2.x reads `--X` and not `-0X`; `test_interop/test_embedded_attachments.ts` pins both.
- **Unsupported:** the v2 tables of KERIpy 1.x are incompatible with the spec, and so is KERIpy before 1.3.

`drift.test.ts` lists every difference from the releases in `fixtures/codes/`. When following KERIpy, ignore `.dev` releases, and change v2 only when the spec changes.

## 9. When to consult the upstream spec

- Looking up a code that is not in `src/cesr/tables/`.
- Reading a primitive that is only in the table `others`, such as a cipher.
- Op codes (selector `_`) — reserved space, mostly unspecified.
- Pad-size / lead-byte edge cases — the spec has worked examples.

Direct links:

- [Composability and pad-size theory](https://github.com/trustoverip/kswg-cesr-specification/blob/main/spec/spec-body.md#composability-and-domain-representations)
- [Master code table (Annex A)](https://github.com/trustoverip/kswg-cesr-specification/blob/main/spec/spec-body.md#annex-a)
- [Cold-start parsing](https://github.com/trustoverip/kswg-cesr-specification/blob/main/spec/spec-body.md#cold-start-stream-parsing-problem)
