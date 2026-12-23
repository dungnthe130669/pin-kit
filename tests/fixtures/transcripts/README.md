Hand-written SYNTHETIC logs (opencode: an export document + a `run --format json` event stream), one per supported agent CLI, following the formats verified from public source (see
docs/PROVIDERS.md). They contain no real data. Fields the adapters mark UNVERIFIED are exercised here but the
real tools may differ. Each file includes deliberate edge cases (duplicate token_count, corrupt line, repeated message
id, failed tool call, redacted model name) that tests/test_adapters.py asserts on.
