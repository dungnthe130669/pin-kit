"""Adapter registry PORT (dependency rule: deployment -> adapters -> core). Core never imports `adapters`; it asks this
module for an adapter, and the `adapters` package registers its resolver here when it is imported (adapters -> core is the
allowed direction). An entry point (bin/*, a deployment, a test) therefore only has to `import adapters`.
install(resolver): resolver(name, mapping=None) -> Adapter instance, raising KeyError for an unknown name."""

_RESOLVER = None


class NoRegistryError(RuntimeError):
    pass


def install(resolver):
    """Register the resolver (last registration wins; adapters/__init__.py does this on import)."""
    global _RESOLVER
    _RESOLVER = resolver


def installed():
    return _RESOLVER is not None


def get(name, mapping=None):
    if _RESOLVER is None:
        raise NoRegistryError("no adapter registry installed (an entry point must `import adapters` before core asks for an adapter)")
    return _RESOLVER(name, mapping=mapping)
