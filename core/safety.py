"""Shared fail-closed primitives (0.18.0). stdlib only, leaf module (imports core.secrets lazily).

One implementation each, used by every schema/reader/writer instead of per-site copies:
  finite_number / all_finite   the single finite-number domain (no NaN/Infinity anywhere in persisted JSON)
  valid_usage                  the single "is this a reported token-usage object" rule (traces, upgraders, adapters, kit-cost)
  redact_identifier            the single way an untrusted string reaches an error message / violation / rule name
  safe_text                    redact THEN truncate (never truncate first: a token straddling the cut would survive)
  write_atomic / dumps_strict  the single durable writer: tempfile + fsync(file) + replace + fsync(dir); allow_nan=False"""
import hashlib
import json
import math
import os
import re
import tempfile

TOKEN_KEYS = ("input", "cache_creation", "cache_read", "output")
MAX_REDACT_INPUT = 4096
_PLAIN = re.compile(r"\A[A-Za-z0-9._-]+\Z")
_LOOSE = None


MAX_INT = 2 ** 63


def finite_number(v):
    """The one finite-number domain: a real int/float, not bool, not NaN/Infinity, and an int must fit 64 bits (a 10**400 "token count"
    is not a number this kit can price or sum: refused as a typed non-number instead of OverflowError downstream)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    if isinstance(v, int):
        return -MAX_INT < v < MAX_INT
    return math.isfinite(v)


def all_finite(o):
    """True iff no float anywhere in the (iteratively walked) document is NaN/Infinity."""
    stack = [o]
    while stack:
        x = stack.pop()
        if isinstance(x, float):
            if not math.isfinite(x):
                return False
        elif isinstance(x, dict):
            stack.extend(x.values())
        elif isinstance(x, (list, tuple)):
            stack.extend(x)
    return True


def bucket(v):
    """A reported token bucket: a finite, non-negative, whole number (not bool) -> int, else None (NOT a report)."""
    if not finite_number(v) or v < 0 or v >= MAX_INT or int(v) != v:    # ONE finite integer domain: [0, 2**63) - 1e308 is finite but not a token count
        return None
    return int(v)


def parse_est_tokens(text):
    """THE validator for `--est-tokens` JSON (F06): an object whose keys are a non-empty subset of TOKEN_KEYS and whose values are
    `bucket` numbers (finite whole non-negative, not bool, < 2**63). -> {bucket: int} with unset buckets 0. Anything else (not JSON,
    NaN/Infinity, list, unknown key, negative, bool, 1e999) raises NumberError WITHOUT echoing the input."""
    try:
        o = loads_strict(text) if isinstance(text, str) else text
    except (ValueError, RecursionError):
        raise NumberError("--est-tokens must be a JSON object of token counts")
    if not isinstance(o, dict) or not o or any(k not in TOKEN_KEYS for k in o):
        raise NumberError("--est-tokens must be a non-empty JSON object with keys input, cache_creation, cache_read, output")
    out = {k: 0 for k in TOKEN_KEYS}
    for k, v in o.items():
        b = bucket(v)
        if b is None:
            raise NumberError("--est-tokens: every bucket must be a finite whole non-negative number")
        out[k] = b
    return out


def valid_usage(u):
    """-> {bucket: int} when `u` is a reported usage object, else None (= usage UNKNOWN, never zeros). Reported = a dict with at least
    one recognized bucket holding a valid number; a bucket the tool did not report inside a reported turn counts as 0."""
    if not isinstance(u, dict):
        return None
    vals = {k: bucket(u.get(k)) for k in TOKEN_KEYS}
    if all(v is None for v in vals.values()):
        return None
    return {k: v or 0 for k, v in vals.items()}


def _sha8(s):
    return hashlib.sha256(str(s).encode("utf-8", "replace")).hexdigest()[:8]


def _compile_loose(name, pattern):
    """Without `\\b` the jwt rule restarts at every `eyJ` of one long run (quadratic: hours on an 8 MiB file). Try it once per run of its
    alphabet instead, at the first `eyJ` (a later one in the same run cannot match when the first does not); group `tok` is the finding."""
    if name == "jwt":
        pattern = r"(?<![A-Za-z0-9_-])(?:(?!eyJ)[A-Za-z0-9_-])*(?P<tok>%s)" % pattern
    return re.compile(pattern)


def _loose():
    """Built-in rules WITHOUT word-boundary anchors: identifiers/audit text are judged more strictly than artifacts, so a token glued to
    word characters (`xxxghp_...`, which `\\b` would not match) is still caught here."""
    global _LOOSE
    if _LOOSE is None:
        from core import secrets
        _LOOSE = [(n, _compile_loose(n, p.replace("\\b", ""))) for n, p in secrets.BUILTIN_RULES]
    return _LOOSE


def _findings(s):
    """-> (redacted_text, [{"rule"}...]) using the loose built-in rules; ANY failure counts as a finding (fail closed)."""
    try:
        spans = sorted((m.start("tok" if "tok" in rx.groupindex else 0), m.end(), n)
                       for n, rx in _loose() for m in rx.finditer(s) if m.end() > m.start())
        out, pos, found = [], 0, []
        for st, en, n in spans:
            found.append({"rule": n})
            if st < pos:
                pos = max(pos, en) if en > pos else pos
                continue
            out.append(s[pos:st])
            out.append("[REDACTED:%s:%s]" % (n, _sha8(s[st:en])))
            pos = en
        out.append(s[pos:])
        return "".join(out), found
    except Exception:  # noqa: BLE001
        return None, [{"rule": "matcher-error"}]


def token_shaped(s):
    """True when `s` contains a secret-token shape under the LOOSE built-in rules (no word-boundary anchors: a token glued to word
    characters still counts) or the matcher itself fails (fail closed). Used for run names and rule names."""
    if not isinstance(s, str):
        return True
    try:
        return any(rx.search(s) for _, rx in _loose())      # first hit is enough: no need to collect every span
    except Exception:  # noqa: BLE001 - fail closed
        return True


def redact_identifier(s, maxlen=80, prefix="id"):
    """Value-free rendering of an UNTRUSTED string for errors/audit/violations/rule names: returned verbatim only when it is short,
    plain ([A-Za-z0-9._-]) and matches no secret rule; anything else becomes `<prefix>-<sha8>`. Never raises, never echoes a token."""
    if not isinstance(s, str):
        return "[non-string]"
    if len(s) <= maxlen and _PLAIN.match(s) and not _findings(s)[1]:
        return s
    return "%s-%s" % (prefix, _sha8(s))


def frag(v):
    """Opaque fragment of ANY value for an error message: `v-<sha8>` of its repr. Lets two errors be correlated, reveals nothing."""
    return "v-%s" % _sha8(repr(v))


def redact_text(s):
    """Redact (never truncate) a string: secret-shaped spans become [REDACTED:rule:sha8]; unchanged otherwise. Huge input -> opaque marker.
    The deep choke point for every persisted string (see redact_deep)."""
    if len(s) > 4 * MAX_REDACT_INPUT * 16:
        return "[too-long:%s]" % _sha8(s)
    red, found = _findings(s)
    if red is None:
        return "[redaction-failed:%s]" % _sha8(s)
    return red if found else s


def redact_deep(o):
    """Copy of a JSON-like document with EVERY string (values and dict keys) passed through redact_text. The single choke point used by
    save_state / write_record / violation: nothing derived from an agent, a trace or an operator string reaches disk unredacted."""
    if isinstance(o, str):
        return redact_text(o)
    if isinstance(o, dict):
        return {(redact_text(k) if isinstance(k, str) else k): redact_deep(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [redact_deep(x) for x in o]
    return o


def safe_text(s, maxlen):
    """Redact the WHOLE string, then truncate (over MAX_REDACT_INPUT => opaque marker). Never returns a value-bearing prefix."""
    if not isinstance(s, str):
        return None
    if len(s) > MAX_REDACT_INPUT:
        return "[too-long:%s]" % _sha8(s)
    red, found = _findings(s)
    if red is None:
        return "[redaction-failed:%s]" % _sha8(s)
    return red[:maxlen]  # trunc-ok: already redacted: redact THEN truncate


_NUM_RE = re.compile(r"\A[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]{1,4})?\Z")
_INT_RE = re.compile(r"\A[0-9]{1,15}\Z")
MAX_CLI_NUMBER = 1e15


class NumberError(ValueError):
    """A rejected numeric CLI/env argument. The message names the flag and the rule, NEVER the rejected value."""


def parse_number(text, name="value", positive=False, integer=False, maximum=MAX_CLI_NUMBER):
    """THE one parser for every numeric CLI/env argument (engineering guard, tests/test_guards.py): plain decimal digits only
    (optional fraction/exponent), so `nan`, `inf`, `-1`, `0x10`, `1_0`, ` 5`, `+5`, `1e999` are all refused. -> float (int when
    `integer`). `positive` additionally refuses 0. Raises NumberError (a ValueError) without echoing the input."""
    if isinstance(text, bool) or not isinstance(text, (str, int, float)):
        raise NumberError("%s must be a finite non-negative number" % redact_identifier(name))
    s = text if isinstance(text, str) else repr(text)
    if integer:
        if not _INT_RE.match(s):
            raise NumberError("%s must be a non-negative whole number (digits only)" % redact_identifier(name))
        v = int(s)
    else:
        if not _NUM_RE.match(s):
            raise NumberError("%s must be a finite non-negative decimal number" % redact_identifier(name))
        try:
            v = float(s)
        except (ValueError, OverflowError):
            raise NumberError("%s is not a finite number" % redact_identifier(name))
    if not math.isfinite(v) or v > maximum:
        raise NumberError("%s is out of range (finite, <= %d)" % (redact_identifier(name), maximum))
    if positive and v <= 0:
        raise NumberError("%s must be > 0" % redact_identifier(name))
    return v


def parse_int(text, name="value", positive=False, maximum=MAX_CLI_NUMBER):
    return parse_number(text, name, positive=positive, integer=True, maximum=maximum)


def _reject_constant(c):
    raise ValueError("non-finite JSON constant refused")


def loads_strict(text):
    """json.loads that refuses NaN/Infinity/-Infinity constants (the stdlib accepts them by default)."""
    return json.loads(text, parse_constant=_reject_constant)


def write_text_atomic(path, text, mode=None):
    write_atomic(path, text.encode("utf-8"), mode)


def dumps_strict(obj, **kw):
    """json.dumps that refuses NaN/Infinity (ValueError) instead of emitting non-standard JSON."""
    kw.setdefault("allow_nan", False)
    return json.dumps(obj, **kw)


def _fsync_dir(d):
    try:
        fd = os.open(d, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:                                   # some filesystems refuse directory fsync: best effort, documented
        pass
    finally:
        os.close(fd)


def makedirs_durable(d):
    """os.makedirs(d, exist_ok=True) that also fsyncs every directory it created AND the first pre-existing ancestor that gained an
    entry (F17): without that the new directory entries themselves may not survive power loss even though the file inside was fsynced."""
    d = os.path.abspath(d)
    missing, p = [], d
    while not os.path.isdir(p):
        missing.append(p)
        parent = os.path.dirname(p)
        if parent == p:
            break
        p = parent
    os.makedirs(d, exist_ok=True)
    for m in missing:                                  # deepest first is irrelevant for correctness; every level is synced
        _fsync_dir(m)
    if missing:
        _fsync_dir(p)
    return missing


def write_atomic(path, data, mode=None):
    """Durable atomic replace of `path` with bytes `data`: temp file in the same directory, write + flush + fsync(file),
    os.replace, then fsync(directory) so the rename itself survives power loss. A crash leaves the old or the new file, never a
    torn one; without the fsyncs a power loss could leave an empty/torn file even though replace() was atomic."""
    d = os.path.dirname(path) or "."
    makedirs_durable(d)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if mode is not None:
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    _fsync_dir(d)


def write_json_atomic(path, obj, **kw):
    kw.setdefault("indent", 2)
    kw.setdefault("sort_keys", True)
    write_atomic(path, (dumps_strict(obj, **kw) + "\n").encode("utf-8"))
