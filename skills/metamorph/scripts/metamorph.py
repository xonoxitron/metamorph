#!/usr/bin/env python3
"""metamorph: operator CLI for the zero-day metamorphosis loop (Python 3.9+, stdlib only)."""

from __future__ import annotations

import sys

VERSION = "3.0.0"
TEMPLATE_FILES = [
    "00-scope.md", "target-map.json", "cve-map.json", "poc-digest.md",
    "poc-provenance.json", "root-cause.md", "hypotheses.json", "lateral-log.md",
    "chain.json", "lab-validation.md", "novelty-dossier.md", "weaponization.md",
    "cve-request.json", "advisory.md", "detection.md", "retro.md",
]

if __name__ == "__main__" and len(sys.argv) == 2 and sys.argv[1] in ("--version", "-V"):
    print("metamorph " + VERSION)
    raise SystemExit(0)

import os
import types
from typing import Any

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)


def __getattr__(name: str) -> Any:
    import metamorph_lib

    return metamorph_lib.resolve_export(name)


def __dir__() -> list[str]:
    import metamorph_lib

    return sorted(set(globals()) | set(metamorph_lib.EXPORTS))


class _FacadeModule(types.ModuleType):
    """Lazy module facade forwarding attribute reads and mock patches to submodules."""

    def __getattr__(self, name: str) -> Any:
        return __getattr__(name)

    def __setattr__(self, name: str, value: Any) -> None:
        import metamorph_lib

        if name in metamorph_lib.EXPORTS:
            mod = metamorph_lib.get_export_module(name)
            if name not in self.__dict__:
                object.__setattr__(self, f"_orig_{name}", getattr(mod, name))
            setattr(mod, name, value)
        object.__setattr__(self, name, value)

    def __delattr__(self, name: str) -> None:
        import metamorph_lib

        orig_key = f"_orig_{name}"
        if name in metamorph_lib.EXPORTS and orig_key in self.__dict__:
            setattr(metamorph_lib.get_export_module(name), name, self.__dict__.pop(orig_key))
        object.__delattr__(self, name)


def main(argv: list[str] | None = None) -> int:
    from metamorph_lib.cli import main as _cli_main

    return _cli_main(argv)


if __name__ in sys.modules:
    sys.modules[__name__].__class__ = _FacadeModule

if __name__ == "__main__":
    raise SystemExit(main())
