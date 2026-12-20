#!/usr/bin/env python
"""Write one query, reply and exchange, without attachments, into keri-<version>.json."""

import argparse
import importlib.metadata
import json
from pathlib import Path

from keri.core import eventing

KERIPY = importlib.metadata.version("keri")
KERIPY_2 = KERIPY.startswith("2.")

SENDER = "EFAWQA1ktXrt5BFptVJrx6zKT8n6UIqU1XDP0tSB6yUS"
RECIPIENT = "EIDJUg2eR8YGZssffpuqQyiXcRVz2_Gw_fcAVWpUMie1"
EXCHANGE = "ENPXp1vQzRF6JwIuS-mp2U8Uf1MoADoP_GqQ62VsDZWY"
PRIOR = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"
STAMP = "2025-04-17T21:53:17.019676+00:00"


def exchange():
    fields = {"route": "/challenge/response", "sender": SENDER}
    if KERIPY_2:
        return eventing.exchange(
            **fields,
            receiver=RECIPIENT,
            xid=EXCHANGE,
            prior=PRIOR,
            modifiers={"a": "b"},
            attributes={"words": ["one", "two"]},
            stamp=STAMP,
            kind="JSON",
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


# The default of KERIpy 2 is a CESR body, which keri-js does not read.
sender = {"pre": SENDER, "kind": "JSON"} if KERIPY_2 else {}
messages = {
    "qry": eventing.query(
        **sender, route="logs", replyRoute="/reply", query={"i": RECIPIENT}, stamp=STAMP
    ),
    "rpy": eventing.reply(
        **sender,
        route="/loc/scheme",
        data={"eid": SENDER, "scheme": "http", "url": "http://localhost:5642/"},
        stamp=STAMP,
    ),
    "exn": exchange(),
}

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path, help="where keri-<version>.json is written")
target = parser.parse_args().directory / f"keri-{KERIPY}.json"
target.parent.mkdir(parents=True, exist_ok=True)
target.write_text(
    json.dumps(
        {name: {"sad": serder.ked, "raw": serder.raw.decode("utf-8")} for name, serder in messages.items()},
        indent=2,
    )
    + "\n"
)
print(target)
