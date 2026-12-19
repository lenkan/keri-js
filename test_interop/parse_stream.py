"""Reads a CESR stream from stdin with KERIpy's own parser, and prints what it handed to an exchanger."""

import json
import logging
import sys

from keri import help
from keri.core import parsing
try:
    from keri.core import coring
    coring.Vrsn_1_0
except AttributeError:
    from keri import kering as coring


class Exchanger:
    def __init__(self):
        self.events = []

    def processEvent(self, serder, tsgs=None, cigars=None, pathed=None, **_):
        self.events.append(
            {
                "said": serder.said,
                "signers": [str(pre.qb64) for pre, *_ in (tsgs or [])],
                "couples": len(cigars or []),
                "pathed": [{"size": len(group), "start": bytes(group[:12]).decode()} for group in pathed or []],
            }
        )


errors = []


class Capture(logging.Handler):
    def emit(self, record):
        errors.append(record.getMessage())


logger = help.ogler.getLogger()
logger.setLevel(logging.DEBUG)
logger.addHandler(Capture())

exchanger = Exchanger()
stream = bytearray(sys.stdin.buffer.read())
# KERIpy 2.x reads streams as CESR 2 unless told otherwise, and 1.x has no such argument.
options = {}
if len(sys.argv) > 1:
    options["version"] = coring.Vrsn_1_0
parsing.Parser(exc=exchanger, **options).parse(ims=stream)

print(json.dumps({"events": exchanger.events, "left": len(stream), "errors": errors}))
