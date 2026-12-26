#!/usr/bin/env python
"""Dumps the message fields of the installed KERIpy, to compare src/core/messages/versions with."""

import importlib.metadata
import json

# `keri.core.eventing` must be imported first, since importing serdering on its own hits a circular
# import in KERIpy 1.x.
from keri.core import eventing  # noqa: F401
from keri.core.serdering import Serder


def message(fields) -> dict:
    return {
        "fields": list(fields.alls),
        "optional": list(fields.opts),
        "saids": list(fields.saids),
        "strict": fields.strict,
    }


print(
    json.dumps(
        {
            "keripy": importlib.metadata.version("keri"),
            "protocols": {
                protocol: {
                    str(version.major): {ilk or "": message(fields) for ilk, fields in messages.items()}
                    for version, messages in versions.items()
                }
                for protocol, versions in Serder.Fields.items()
            },
        },
        indent=2,
    )
)
