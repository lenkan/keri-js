#!/usr/bin/env python
"""Dumps the CESR codes of the installed KERIpy, to compare src/cesr/tables with."""

import importlib.metadata
import json

from keri.core import coring, counting, indexing


def codes(codex) -> dict[str, str]:
    return {
        name: code
        for name, code in vars(type(codex)).items()
        if isinstance(code, str) and not name.startswith("__")
    }


def sizes(table) -> dict[str, dict[str, int]]:
    return {
        code: {key: getattr(size, key, None) or 0 for key in ("hs", "ss", "xs", "os", "fs", "ls")}
        for code, size in table.items()
    }


print(
    json.dumps(
        {
            "keripy": importlib.metadata.version("keri"),
            "counters": {"1": codes(counting.CtrDex_1_0), "2": codes(counting.CtrDex_2_0)},
            "master": {"codes": codes(coring.MtrDex), "sizes": sizes(coring.Matter.Sizes)},
            "indexed": {
                "codes": codes(indexing.IdrDex),
                "sizes": sizes(indexing.Indexer.Sizes),
                "currentOnly": sorted(codes(indexing.IdxCrtSigDex).values()),
            },
            "types": {
                "aid": sorted(codes(coring.PreDex).values()),
                "key": sorted(codes(coring.PreNonDigDex).values()),
                "digest": sorted(codes(coring.DigDex).values()),
                "number": sorted(codes(coring.NumDex).values()),
                "tag": sorted(codes(coring.TagDex).values()),
                "path": sorted(codes(coring.BexDex).values()),
            },
        },
        indent=2,
    )
)
