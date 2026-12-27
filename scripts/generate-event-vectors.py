#!/usr/bin/env python
"""Write one KERI interop vector file per key event log, into keri-<version>/."""

import argparse
import functools
import importlib.metadata
import json
import random
from pathlib import Path

# `keri.core.eventing` must be imported before `keri.db.basing` — importing basing first hits a
# circular import between the two.
from keri.core import eventing, parsing
from keri.core.coring import Diger, MtrDex, Seqner
from keri.core.counting import Codens, Counter
from keri.core.eventing import delcept, deltate, incept, interact, messagize, receipt, rotate
from keri.core.signing import Signer
from keri.db import basing
from keri.kering import Vrsn_1_0

random.seed(0)

# KERIpy 2 writes version 2 unless it is told otherwise, and its `messagize` has other arguments.
KERIPY = importlib.metadata.version("keri")
KERIPY_2 = KERIPY.startswith("2.")

if KERIPY_2:
    # Its default is a CESR body, which keri-js does not read.
    delcept, deltate, incept, interact, receipt, rotate = (
        functools.partial(create, kind="JSON")
        for create in (delcept, deltate, incept, interact, receipt, rotate)
    )


def attach(serder, source=None, **signatures):
    """The event with its attachments, on the version of the code tables that belongs to it."""
    if not KERIPY_2:
        # keripy attaches a delegation source seal outside messagize, which does not know about it
        # (habbing.makeOwnEvent), so the pipelined group has to be closed by hand once it is on.
        stream = messagize(serder=serder, pipelined=source is None, **signatures)
        if source is None:
            return stream
        attachments = stream[len(serder.raw) :].decode("utf-8") + source_seal(source)
        group = Counter(Codens.AttachmentGroup, count=len(attachments) // 4, gvrsn=Vrsn_1_0)
        return serder.raw + (group.qb64 + attachments).encode("utf-8")

    bonds = None
    if source is not None:
        from keri.core.coring import Number
        from keri.core.structing import SealSource

        bonds = [SealSource(s=Number(snh=source.ked["s"]), d=Diger(qb64=source.said))]
    return messagize(serder=serder, bonds=bonds, gvrsn=serder.pvrsn, **signatures)


def make_signer(transferable=True):
    return Signer(raw=random.randbytes(32), code=MtrDex.Ed25519_Seed, transferable=transferable)


def commitment(signer, code=MtrDex.Blake3_256):
    # Digest of the qb64 public key, not its raw bytes.
    return Diger(ser=signer.verfer.qb64b, code=code).qb64


def key(signer):
    # The same seed derives a transferable D… and a non-transferable B… key, so the log has to say
    # which one it means.
    return {"seed": signer.raw.hex(), "public": signer.verfer.qb64}


def key_state(events, prefix):
    with basing.openDB(name="generate-event-vectors", temp=True) as db:
        kevery = eventing.Kevery(db=db)
        for event in events:
            # KERIpy 2 does not find out from a body which version its attachments have.
            legacy = event["sad"]["v"].startswith("KERI10")
            version = {"version": Vrsn_1_0} if KERIPY_2 and legacy else {}
            stream = event["raw"] + event["attachments"]
            parsing.Parser(kvy=kevery, **version).parse(ims=bytearray(stream.encode("utf-8")))
        if prefix not in kevery.kevers:
            raise SystemExit(f"keripy did not settle {prefix}: it settled {sorted(kevery.kevers)}")
        state = kevery.kevers[prefix].state()._asdict()

    # First-seen wall clock — would differ on every run.
    del state["dt"]
    return state


def source_seal(serder):
    counter = Counter(Codens.SealSourceCouples, count=1, gvrsn=Vrsn_1_0)
    return counter.qb64 + Seqner(snh=serder.ked["s"]).qb64 + serder.said


def key_event_seal(serder):
    return {"i": serder.pre, "s": serder.ked["s"], "d": serder.said}


class Log:
    """
    One key event log, and only what is on the wire. An event carries no constructor arguments and
    no signer list: both are recoverable from `sad` and the signature indices in `attachments`,
    which is what keeps the vectors usable from any implementation.

    A delegated log holds the delegator's events too, in stream order, the way an OOBI response
    delivers them. `state` is then the delegate's — `settles` names which.
    """

    def __init__(self, name, controllers, backers=(), version="2.0" if KERIPY_2 else "1.0", settles=None):
        self.name = name
        self.version = version
        self.controllers = controllers
        self.backers = backers
        self.settles = settles
        self.events = []

    def append(self, name, serder, signers, indices=None, witnesses=(), source=None, ondices=None):
        indices = list(range(len(signers))) if indices is None else indices
        ondices = indices if ondices is None else ondices
        # An ondex of None is for a key that was not committed to.
        sigers = [
            signers[index].sign(serder.raw, index, only=ondex is None, ondex=ondex)
            for index, ondex in zip(indices, ondices)
        ]
        wigers = [witness.sign(serder.raw, index) for index, witness in enumerate(witnesses)]

        self.record(name, serder, attach(serder, source, sigers=sigers, wigers=wigers))

    def receipt(self, name, event, backers, indices=(), receiptors=()):
        """A receipt travels as its own message, signed over the event it receipts, not over itself."""
        serder = receipt(pre=event.pre, sn=event.sn, said=event.said)

        wigers = [backers[index].sign(event.raw, index) for index in indices]
        cigars = [receiptor.sign(event.raw) for receiptor in receiptors]

        if KERIPY_2:
            self.record(name, serder, attach(serder, wigers=wigers, cigars=cigars))
        else:
            # Without an attachment group, as `Hab.receipt` writes it. KERIpy's controller strips one
            # count code off the receipt a witness sends back, and expects the couples after it.
            self.record(name, serder, messagize(serder=serder, wigers=wigers, cigars=cigars))

    def record(self, name, serder, stream):
        # Sliced as bytes before decoding: `len(serder.raw)` counts bytes, and the first non-ASCII
        # field would otherwise cut the body short and spill it into the attachment.
        attachments = stream[len(serder.raw) :].decode("utf-8")
        self.events.append(
            {
                "name": name,
                "sad": serder.ked,
                "raw": serder.raw.decode("utf-8"),
                "attachments": attachments,
            }
        )

    def dump(self):
        settles = self.settles or self.events[0]["sad"]["i"]

        return {
            "keripy": KERIPY,
            "name": self.name,
            "version": self.version,
            "controllers": [key(signer) for signer in self.controllers],
            "backers": [key(signer) for signer in self.backers],
            "events": self.events,
            "state": key_state(self.events, settles),
        }


def single():
    current = make_signer()
    next_ = make_signer()
    after = make_signer()
    log = Log("singlesig", [current, next_, after])

    # Without code= keripy derives a basic prefix from the public key, not a self-addressing one.
    inception = incept(keys=[current.verfer.qb64], ndigs=[commitment(next_)], code=MtrDex.Blake3_256)
    log.append("icp", inception, [current])

    interaction = interact(pre=inception.pre, dig=inception.said, sn=1)
    log.append("ixn-no-data", interaction, [current])

    interaction = interact(pre=inception.pre, dig=interaction.said, sn=2, data=[{"msg": "foobar"}])
    log.append("ixn-data", interaction, [current])

    rotation = rotate(
        pre=inception.pre,
        keys=[next_.verfer.qb64],
        dig=interaction.said,
        sn=3,
        ndigs=[commitment(after)],
    )
    log.append("rot", rotation, [next_])

    interaction = interact(pre=inception.pre, dig=rotation.said, sn=4)
    log.append("ixn-after-rot", interaction, [next_])

    return log


def multisig(name, threshold):
    current = [make_signer() for _ in range(3)]
    next_ = [make_signer() for _ in range(3)]
    after = [make_signer() for _ in range(3)]
    log = Log(name, current + next_ + after)

    inception = incept(
        keys=[signer.verfer.qb64 for signer in current],
        isith=threshold,
        ndigs=[commitment(signer) for signer in next_],
        nsith=threshold,
        code=MtrDex.Blake3_256,
    )
    log.append("icp", inception, current, indices=[0, 2])

    interaction = interact(pre=inception.pre, dig=inception.said, sn=1)
    log.append("ixn", interaction, current, indices=[0, 1])

    rotation = rotate(
        pre=inception.pre,
        keys=[signer.verfer.qb64 for signer in next_],
        dig=interaction.said,
        sn=2,
        isith=threshold,
        ndigs=[commitment(signer) for signer in after],
        nsith=threshold,
    )
    log.append("rot", rotation, next_, indices=[0, 2])

    return log


def backers():
    signers = [make_signer() for _ in range(4)]
    witnesses = [make_signer(transferable=False) for _ in range(4)]
    keys = [witness.verfer.qb64 for witness in witnesses]
    log = Log("backers", signers, witnesses)

    inception = incept(
        keys=[signers[0].verfer.qb64],
        ndigs=[commitment(signers[1])],
        wits=keys[:3],
        code=MtrDex.Blake3_256,
    )
    log.append("icp", inception, [signers[0]], witnesses=witnesses[:3])

    cut = rotate(
        pre=inception.pre,
        keys=[signers[1].verfer.qb64],
        dig=inception.said,
        sn=1,
        ndigs=[commitment(signers[2])],
        wits=keys[:3],
        cuts=[keys[0]],
    )
    log.append("rot-cut-backer", cut, [signers[1]], witnesses=witnesses[1:3])

    add = rotate(
        pre=inception.pre,
        keys=[signers[2].verfer.qb64],
        dig=cut.said,
        sn=2,
        ndigs=[commitment(signers[3])],
        wits=keys[1:3],
        adds=[keys[3]],
    )
    log.append("rot-add-backer", add, [signers[2]], witnesses=witnesses[1:4])

    return log


def hex_threshold():
    current = [make_signer() for _ in range(10)]
    next_ = [make_signer() for _ in range(10)]
    log = Log("hex-threshold", current + next_)

    # Ten of ten, which KERI writes as "a" — the smallest threshold where hex and decimal differ.
    inception = incept(
        keys=[signer.verfer.qb64 for signer in current],
        isith=10,
        ndigs=[commitment(signer) for signer in next_],
        nsith=10,
        code=MtrDex.Blake3_256,
    )
    log.append("icp", inception, current)

    return log


def delegated():
    delegator_current, delegator_next = make_signer(), make_signer()
    current, next_, after = make_signer(), make_signer(), make_signer()

    delegator = incept(
        keys=[delegator_current.verfer.qb64],
        ndigs=[commitment(delegator_next)],
        code=MtrDex.Blake3_256,
    )

    dip = delcept(
        keys=[current.verfer.qb64],
        delpre=delegator.pre,
        ndigs=[commitment(next_)],
        code=MtrDex.Blake3_256,
    )

    drt = deltate(
        pre=dip.pre,
        keys=[next_.verfer.qb64],
        dig=dip.said,
        sn=1,
        ndigs=[commitment(after)],
    )

    anchor_dip = interact(pre=delegator.pre, dig=delegator.said, sn=1, data=[key_event_seal(dip)])
    anchor_drt = interact(pre=delegator.pre, dig=anchor_dip.said, sn=2, data=[key_event_seal(drt)])

    log = Log(
        "delegated",
        [delegator_current, delegator_next, current, next_, after],
        settles=dip.pre,
    )

    # An anchor has to be seen before the event it approves, or keripy escrows that event instead
    # of settling it.
    log.append("delegator-icp", delegator, [delegator_current])
    log.append("delegator-ixn-dip", anchor_dip, [delegator_current])
    log.append("dip", dip, [current], source=anchor_dip)
    log.append("delegator-ixn-drt", anchor_drt, [delegator_current])
    log.append("drt", drt, [next_], source=anchor_drt)

    return log


def config_traits():
    current, next_, after = make_signer(), make_signer(), make_signer()
    log = Log("config-traits", [current, next_, after])

    inception = incept(
        keys=[current.verfer.qb64],
        ndigs=[commitment(next_)],
        cnfg=["EO", "DND"],
        code=MtrDex.Blake3_256,
    )
    log.append("icp", inception, [current])

    # An establishment event, so `EO` permits it.
    rotation = rotate(
        pre=inception.pre,
        keys=[next_.verfer.qb64],
        dig=inception.said,
        sn=1,
        ndigs=[commitment(after)],
    )
    log.append("rot", rotation, [next_])

    return log


def receipts():
    current, next_ = make_signer(), make_signer()
    witnesses = [make_signer(transferable=False) for _ in range(2)]
    watcher = make_signer(transferable=False)

    log = Log("receipts", [current, next_], witnesses + [watcher])

    inception = incept(
        keys=[current.verfer.qb64],
        ndigs=[commitment(next_)],
        wits=[witness.verfer.qb64 for witness in witnesses],
        code=MtrDex.Blake3_256,
    )
    log.append("icp", inception, [current], witnesses=witnesses)

    log.receipt("rct-witness", inception, witnesses, indices=[0])
    # A backer receipting in the generic form. keripy promotes the couple to an indexed signature,
    # because the prefix it names is in the witness list.
    log.receipt("rct-couple", inception, witnesses, receiptors=[witnesses[1]])
    # Both groups in one message, which is the only thing that pins their order.
    log.receipt("rct-mixed", inception, witnesses, indices=[0], receiptors=[watcher])

    return log


def upgraded():
    """A log that begins in version 1 and goes on in version 2, as KERIpy 2 does with older logs."""
    current, next_, after = make_signer(), make_signer(), make_signer()
    log = Log("upgraded", [current, next_, after], version="1.0 to 2.0")

    inception = incept(
        keys=[current.verfer.qb64],
        ndigs=[commitment(next_)],
        code=MtrDex.Blake3_256,
        version=Vrsn_1_0,
    )
    log.append("icp", inception, [current])

    interaction = interact(pre=inception.pre, dig=inception.said, sn=1, version=Vrsn_1_0)
    log.append("ixn-v1", interaction, [current])

    rotation = rotate(
        pre=inception.pre,
        keys=[next_.verfer.qb64],
        dig=interaction.said,
        sn=2,
        ndigs=[commitment(after)],
    )
    log.append("rot-v2", rotation, [next_])

    interaction = interact(pre=inception.pre, dig=rotation.said, sn=3)
    log.append("ixn-v2", interaction, [next_])

    return log


def reordered():
    """A rotation that lists the next keys in another order, so each signature names its prior next key."""
    current = make_signer()
    next_ = [make_signer() for _ in range(2)]
    after = make_signer()
    log = Log("reordered", [current, *next_, after])

    inception = incept(
        keys=[current.verfer.qb64],
        ndigs=[commitment(signer) for signer in next_],
        nsith="2",
        code=MtrDex.Blake3_256,
    )
    log.append("icp", inception, [current])

    rotation = rotate(
        pre=inception.pre,
        keys=[next_[1].verfer.qb64, next_[0].verfer.qb64],
        dig=inception.said,
        sn=1,
        isith="2",
        ndigs=[commitment(after)],
    )
    log.append("rot", rotation, [next_[1], next_[0]], ondices=[1, 0])

    return log


def augmented():
    """A rotation that adds a key that was not committed to, and holds back one that was."""
    current, added, after = make_signer(), make_signer(), make_signer()
    next_ = [make_signer() for _ in range(3)]
    log = Log("augmented", [current, *next_, added, after])

    inception = incept(
        keys=[current.verfer.qb64],
        ndigs=[commitment(signer) for signer in next_],
        nsith="2",
        code=MtrDex.Blake3_256,
    )
    log.append("icp", inception, [current])

    keys = [added, next_[0], next_[2]]
    rotation = rotate(
        pre=inception.pre,
        keys=[signer.verfer.qb64 for signer in keys],
        dig=inception.said,
        sn=1,
        isith="2",
        ndigs=[commitment(after)],
    )
    log.append("rot", rotation, keys, ondices=[None, 0, 2])

    interaction = interact(pre=inception.pre, dig=rotation.said, sn=2)
    log.append("ixn-after-rot", interaction, keys, indices=[0, 1])

    return log


def digests(name, code):
    """An inception and next keys with another digest than Blake3, which the events after it check."""
    current, next_, after = make_signer(), make_signer(), make_signer()
    log = Log(name, [current, next_, after])

    inception = incept(keys=[current.verfer.qb64], ndigs=[commitment(next_, code)], code=code)
    log.append("icp", inception, [current])

    rotation = rotate(
        pre=inception.pre,
        keys=[next_.verfer.qb64],
        dig=inception.said,
        sn=1,
        ndigs=[commitment(after, code)],
    )
    log.append("rot", rotation, [next_])

    return log


logs = [
    single(),
    multisig("multisig", "2"),
    multisig("multisig-weighted", ["1/2", "1/2", "1/2"]),
    backers(),
    hex_threshold(),
    delegated(),
    config_traits(),
    receipts(),
    *([upgraded()] if KERIPY_2 else []),
    reordered(),
    digests("sha3-256", MtrDex.SHA3_256),
    digests("blake2b-512", MtrDex.Blake2b_512),
    augmented(),
]

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path, help="where the keri-<version> directory is written")
target = parser.parse_args().directory / f"keri-{KERIPY}"

# The directory is owned by this script, so a renamed log leaves no stale file behind for the
# tests to pick up.
if target.exists():
    for stale in target.glob("*.json"):
        stale.unlink()
target.mkdir(parents=True, exist_ok=True)

for log in logs:
    path = target / f"{log.name}.json"
    path.write_text(json.dumps(log.dump(), indent=2) + "\n")
    print(path)
