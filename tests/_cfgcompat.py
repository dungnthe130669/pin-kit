"""TEST-ONLY shim: most pre-0.15 tests build config layer dicts without `schema_version` (optional before 0.15.0; mandatory now).
Importing this module makes the IN-PROCESS config.resolve / config.validate stamp the current version on version-less dict layers so
those tests keep exercising merge/policy semantics. The strict behaviour is covered by tests/test_abi15.py through
config.STRICT_resolve / STRICT_validate (the originals); CLI tests spawn bin/kit-config, which is always strict."""
from core import config

if not hasattr(config, "STRICT_resolve"):
    config.STRICT_resolve, config.STRICT_validate = config.resolve, config.validate

    def _stamp(d):
        return dict(d, schema_version=config.CONFIG_VERSION) if isinstance(d, dict) and "schema_version" not in d else d

    def resolve(layers):
        return config.STRICT_resolve([(n, _stamp(d)) for n, d in layers])

    def validate(cfg, where="config"):
        return config.STRICT_validate(_stamp(cfg), where)
    config.resolve, config.validate = resolve, validate
