#!/usr/bin/env python
"""
Write one query, reply and exchange into keri-<version>.json, signed by a sender incepted from a seed,
as KERIpy's habitat signs them: a query names the sender's last establishment event, and the others
name the event.
"""

import argparse
import importlib.metadata
import json
import random
from pathlib import Path

from keri.core import eventing
from keri.core.coring import Diger, MtrDex
from keri.core.signing import Signer

KERIPY = importlib.metadata.version("keri")
KERIPY_2 = KERIPY.startswith("2.")

random.seed(0)

RECIPIENT = "EIDJUg2eR8YGZssffpuqQyiXcRVz2_Gw_fcAVWpUMie1"
PRIOR = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"
# A `Date` has milliseconds, and KERI writes microseconds.
STAMP = "2025-04-17T21:53:17.019000+00:00"

# The default of KERIpy 2 is a CESR body, which keri-js does not read.
JSON_BODY = {"kind": "JSON"} if KERIPY_2 else {}

current = Signer(raw=random.randbytes(32), code=MtrDex.Ed25519_Seed, transferable=True)
next_ = Signer(raw=random.randbytes(32), code=MtrDex.Ed25519_Seed, transferable=True)
inception = eventing.incept(
    keys=[current.verfer.qb64],
    ndigs=[Diger(ser=next_.verfer.qb64b, code=MtrDex.Blake3_256).qb64],
    code=MtrDex.Blake3_256,
    **JSON_BODY,
)
SENDER = inception.pre


def sign(serder, last=False, pipelined=True):
    """As `Hab.endorse` does it"""
    sigers = [current.sign(serder.raw, index=0)]
    if KERIPY_2:
        from keri.core.coring import Number, Prefixer

        prefixer = Prefixer(qb64=SENDER)
        if last:
            return eventing.messagize(serder=serder, lsgs=[(prefixer, sigers)], gvrsn=serder.pvrsn)
        tsgs = [(prefixer, Number(sn=0), Diger(qb64=inception.said), sigers)]
        return eventing.messagize(serder=serder, tsgs=tsgs, gvrsn=serder.pvrsn)

    seal = eventing.SealLast(i=SENDER) if last else eventing.SealEvent(i=SENDER, s="0", d=inception.said)
    return eventing.messagize(serder=serder, sigers=sigers, seal=seal, pipelined=pipelined)


def exchange():
    fields = {"route": "/challenge/response", "sender": SENDER}
    if KERIPY_2:
        return eventing.exchange(
            **fields,
            receiver=RECIPIENT,
            prior=PRIOR,
            modifiers={"a": "b"},
            attributes={"words": ["one", "two"]},
            stamp=STAMP,
            **JSON_BODY,
        )

    from keri.peer import exchanging

    serder, _ = exchanging.exchange(
        **fields,
        payload={"words": ["one", "two"]},
        recipient=RECIPIENT,
        dig=PRIOR,
        modifiers={"a": "b"},
        date=STAMP,
    )
    return serder


def forward(signed_inception):
    """An exchange that embeds the signed inception, as `Hab.exchange` writes it. Version 1 only."""
    from keri.peer import exchanging

    serder, end = exchanging.exchange(
        route="/fwd",
        sender=SENDER,
        payload={},
        embeds={"evt": bytes(signed_inception)},
        date=STAMP,
    )
    return serder, sign(serder, pipelined=False) + end


def entry(serder, stream):
    raw = serder.raw.decode("utf-8")
    return {"sad": serder.ked, "raw": raw, "attachments": bytes(stream)[len(raw) :].decode("utf-8")}


sender = {"pre": SENDER, **JSON_BODY} if KERIPY_2 else {}
query = eventing.query(**sender, route="logs", query={"i": RECIPIENT}, stamp=STAMP)
reply = eventing.reply(
    **sender,
    route="/loc/scheme",
    data={"eid": SENDER, "scheme": "http", "url": "http://localhost:5642/"},
    stamp=STAMP,
)
exn = exchange()

if KERIPY_2:
    signed_inception = eventing.messagize(
        serder=inception, sigers=[current.sign(inception.raw, index=0)], gvrsn=inception.pvrsn
    )
else:
    signed_inception = eventing.messagize(serder=inception, sigers=[current.sign(inception.raw, index=0)], pipelined=True)

vectors = {
    "sender": {"seed": current.raw.hex(), "next": next_.raw.hex()},
    "icp": entry(inception, signed_inception),
    "qry": entry(query, sign(query, last=True)),
    "rpy": entry(reply, sign(reply)),
    # `Hab.exchange` does not put the signatures of an exchange in an attachment group.
    "exn": entry(exn, sign(exn, pipelined=False)),
}

if not KERIPY_2:
    vectors["fwd"] = entry(*forward(signed_inception))

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path, help="where keri-<version>.json is written")
target = parser.parse_args().directory / f"keri-{KERIPY}.json"
target.parent.mkdir(parents=True, exist_ok=True)
target.write_text(json.dumps(vectors, indent=2) + "\n")
print(target)
