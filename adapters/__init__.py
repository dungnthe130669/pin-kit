"""Adapter registry. get(name) -> Adapter instance. Names: claude-code, codex, gemini-cli, aider, opencode, generic-jsonl
(the latter needs a mapping: get('generic-jsonl', mapping=path_or_dict))."""
import json


def registry():
    from . import claude_code, codex, gemini_cli, aider, opencode
    return {a.name: a for a in (claude_code.ADAPTER, codex.ADAPTER, gemini_cli.ADAPTER, aider.ADAPTER, opencode.ADAPTER)}


def get(name, mapping=None):
    if name == "generic-jsonl" or mapping is not None:
        from .generic_jsonl import GenericJsonlAdapter
        if isinstance(mapping, str):
            return GenericJsonlAdapter.from_file(mapping)
        return GenericJsonlAdapter(mapping)
    r = registry()
    if name not in r:
        raise KeyError("unknown adapter %s (have %s)" % (_ri(name), sorted(r)))
    return r[name]


# the adapters package registers itself with core's port on import (adapters -> core; core never imports adapters)
from core import adapter_port as _port  # noqa: E402


def _ri(s):
    """Untrusted value -> value-free identifier for error text (core.safety.redact_identifier)."""
    from core import safety
    return safety.redact_identifier(s if isinstance(s, str) else str(s))

_port.install(get)
from . import claude_code as _claude_code  # noqa: E402,F401  (registers its deprecated hook-style alias with core)
