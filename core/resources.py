"""Locate kit executables and packaged data from BOTH a source checkout and an installed wheel. stdlib only.

A wheel installs `script-files` under the interpreter prefix's `bin/` (NOT next to site-packages), so a path computed as
`<package dir>/../bin/<tool>` only works in a checkout. `script()` therefore tries: the checkout `bin/`, the directory of the
running interpreter (a venv's bin), sysconfig's scripts dir, the running tool's own directory, then PATH."""
import os
import shutil
import sys
import sysconfig


def _ri(s):
    """Untrusted value -> value-free identifier for error text (core.safety.redact_identifier)."""
    from core import safety
    return safety.redact_identifier(s if isinstance(s, str) else str(s))


KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def script(name):
    cands = [os.path.join(KIT, "bin", name), os.path.join(os.path.dirname(os.path.abspath(sys.executable)), name),
             os.path.join(sysconfig.get_path("scripts") or "", name)]
    argv0 = os.path.realpath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    if argv0:
        cands.append(os.path.join(os.path.dirname(argv0), name))
    for c in cands:
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    w = shutil.which(name)
    if w:
        return w
    raise FileNotFoundError("kit executable %r not found (looked in: %s, then PATH)" % (_ri(name), _ri(", ".join(c for c in cands if c))))


def generic_mapping_path():
    """The packaged default mapping for the generic-jsonl adapter (adapters/generic-mapping.json, shipped as package data)."""
    try:
        from importlib import resources
        p = resources.files("adapters").joinpath("generic-mapping.json")
        if p.is_file():
            return str(p)
    except Exception:                                  # noqa: BLE001
        pass
    return os.path.join(KIT, "adapters", "generic-mapping.json")
