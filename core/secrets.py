"""Secret scanning + redaction for run artifacts (policy.secrets_policy). stdlib only, generic patterns only.

Modes (monotonic, stricter = later): off < scan-output < deny-on-detect. Legacy names allow/redact/block are accepted as
aliases (allow=off, redact=scan-output, block=deny-on-detect).
  off            nothing is inspected
  scan-output    after a run, the kit-owned artifacts (stdout/stderr logs, trace, report) are scanned; every hit is
                 redacted in place as [REDACTED:<rule>:<sha8>] and recorded as a violation (values are never logged)
  deny-on-detect same, and the run ends in state/outcome `policy_violation`
Scanning is pattern based: it finds known token SHAPES, not arbitrary secrets. Honest limits: docs/SECURITY-MODEL.md."""
import hashlib
import json
import os
import re
import subprocess
import sys

from core import safety

try:                                            # stdlib parser, used ONLY for the static complexity check of untrusted rules
    from re import _parser as _sre_parse, _constants as _sre_const
except ImportError:                             # pragma: no cover (python < 3.11)
    import sre_parse as _sre_parse, sre_constants as _sre_const

REGEX_BUDGET_S = 5.0                            # hard wall-clock budget for matching UNTRUSTED (config-supplied) rules
MAX_RULE_PATTERN = 2000

MODES = ["off", "scan-output", "deny-on-detect"]
ALIASES = {"allow": "off", "redact": "scan-output", "block": "deny-on-detect"}
MAX_SCAN_BYTES = 128 * 1024 * 1024

# (rule name, regex). Generic shapes only. The PEM rule never swallows a closing quote, so redacting inside a JSON
# string keeps the document parseable (a JSON-escaped "\n" is matched as the two characters backslash + n).
BUILTIN_RULES = [
    ("private-key-block", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:[^\"']{0,16384}?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|(?:[A-Za-z0-9+/=\s]|\\n|\\r)*)"),
    ("aws-access-key-id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("github-token", r"\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    ("api-key-sk", r"\bsk-[A-Za-z0-9_-]{16,}"),
    ("slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ("bearer-token", r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{24,}"),
    ("credential-assignment", r"(?i)\b(?:api[_-]?key|secret|token|password|passwd)\b[\"']?\s*[=:]\s*[\"'][A-Za-z0-9+/_.=-]{16,}[\"']"),
]


class RegexBudgetExceeded(Exception):
    """Matching untrusted rules exceeded REGEX_BUDGET_S (or the matcher failed): the text counts as UNSCANNED, never as clean."""


def _has_repeat(sub):
    for op, av in sub:
        if op in (_sre_const.MAX_REPEAT, _sre_const.MIN_REPEAT, getattr(_sre_const, "POSSESSIVE_REPEAT", -1)):
            return True
        for part in (av if isinstance(av, (list, tuple)) else ()):
            if isinstance(part, _sre_parse.SubPattern) and _has_repeat(part):
                return True
            if isinstance(part, (list, tuple)):
                for q in part:
                    if isinstance(q, _sre_parse.SubPattern) and _has_repeat(q):
                        return True
        if isinstance(av, tuple) and len(av) == 4 and isinstance(av[-1], _sre_parse.SubPattern) and _has_repeat(av[-1]):
            return True
    return False


def _walk_complexity(sub, in_repeat):
    """Reject: back-references, and an unbounded/large repeat containing another repeat or an alternation inside a repeat
    (the classic catastrophic shapes `(a+)+`, `(a*)*`, `(a|a)*`, `(a|aa)+`)."""
    C = _sre_const
    for op, av in sub:
        if op in (C.GROUPREF, getattr(C, "GROUPREF_EXISTS", -2)):
            return "back-references are not allowed in untrusted rules"
        if op in (C.MAX_REPEAT, C.MIN_REPEAT, getattr(C, "POSSESSIVE_REPEAT", -1)):
            lo, hi, body = av
            many = hi == C.MAXREPEAT or hi > 1
            if in_repeat and many:
                return "nested repetition"
            if many and _has_repeat(body):
                return "nested repetition"
            r = _walk_complexity(body, in_repeat or many)
            if r:
                return r
        elif op == C.BRANCH:
            if in_repeat:
                return "alternation inside a repetition"
            for br in av[1]:
                r = _walk_complexity(br, in_repeat)
                if r:
                    return r
        elif op == C.SUBPATTERN:
            r = _walk_complexity(av[-1], in_repeat)
            if r:
                return r
        elif op in (C.ASSERT, C.ASSERT_NOT):
            r = _walk_complexity(av[1], in_repeat)
            if r:
                return r
        elif op == getattr(C, "ATOMIC_GROUP", -3):
            r = _walk_complexity(av, in_repeat)
            if r:
                return r
    return None


def complexity_problem(pattern):
    """-> reason string if an UNTRUSTED pattern is rejected by the static check, else None."""
    if len(pattern) > MAX_RULE_PATTERN:
        return "pattern longer than %d characters" % MAX_RULE_PATTERN
    try:
        tree = _sre_parse.parse(pattern)
    except (re.error, RecursionError, OverflowError) as ex:
        return "unparseable-pattern"                     # fixed code: compiler text can echo pattern content (group names, literals)
    try:
        return _walk_complexity(tree, False)
    except RecursionError:
        return "pattern too deeply nested"


_MATCHER = r"""
import json, re, sys
d = json.loads(sys.stdin.buffer.read().decode("utf-8"))
out = []
for i, p in d["rules"]:
    rx = re.compile(p)
    for m in rx.finditer(d["text"]):
        if m.end() > m.start():
            out.append([m.start(), m.end(), i])
sys.stdout.write(json.dumps(out))
"""


def _bounded_spans(text, indexed_patterns):
    """Match untrusted patterns in a separate interpreter with a hard kill budget (no signals; stdlib only)."""
    payload = json.dumps({"text": text, "rules": indexed_patterns}).encode("utf-8", "surrogatepass")
    try:
        r = subprocess.run([sys.executable, "-I", "-c", _MATCHER], input=payload, capture_output=True, timeout=REGEX_BUDGET_S)
    except subprocess.TimeoutExpired:
        raise RegexBudgetExceeded("regex-budget-exceeded")
    except (OSError, ValueError):
        raise RegexBudgetExceeded("regex-matcher-failed")
    if r.returncode != 0:
        raise RegexBudgetExceeded("regex-matcher-failed")
    try:
        return [tuple(x) for x in json.loads(r.stdout)]
    except ValueError:
        raise RegexBudgetExceeded("regex-matcher-failed")


_MATCHER_MANY = r"""
import json, re, sys
d = json.loads(sys.stdin.buffer.read().decode("utf-8"))
rxs = [(i, re.compile(p)) for i, p in d["rules"]]
out = []
for t in d["texts"]:
    sp = []
    for i, rx in rxs:
        for m in rx.finditer(t):
            if m.end() > m.start():
                sp.append([m.start(), m.end(), i])
    out.append(sp)
sys.stdout.write(json.dumps(out))
"""


def _bounded_spans_many(texts, indexed_patterns):
    """Like _bounded_spans for MANY texts in ONE bounded subprocess (one start-up, one budget). -> [[(start, end, rule_index)...] per text]."""
    payload = json.dumps({"texts": texts, "rules": indexed_patterns}).encode("utf-8", "surrogatepass")
    try:
        r = subprocess.run([sys.executable, "-I", "-c", _MATCHER_MANY], input=payload, capture_output=True, timeout=REGEX_BUDGET_S)
    except subprocess.TimeoutExpired:
        raise RegexBudgetExceeded("regex-budget-exceeded")
    except (OSError, ValueError):
        raise RegexBudgetExceeded("regex-matcher-failed")
    if r.returncode != 0:
        raise RegexBudgetExceeded("regex-matcher-failed")
    try:
        return [[tuple(x) for x in sp] for sp in json.loads(r.stdout)]
    except ValueError:
        raise RegexBudgetExceeded("regex-matcher-failed")


_BUILTIN_PATTERNS = {n: p for n, p in BUILTIN_RULES}


def _is_builtin(name, rx):
    return _BUILTIN_PATTERNS.get(name) == rx.pattern


def normalize_mode(m):
    m = ALIASES.get(m, m)
    return m if m in MODES else None


RULE_NAME_RE = re.compile(r"\A[A-Za-z0-9._-]{1,40}\Z")


def _opaque(s):
    return "id-" + hashlib.sha256(str(s).encode("utf-8", "replace")).hexdigest()[:8]


def _builtin_hit(s):
    """A (supposed) rule NAME that itself matches a built-in secret rule is refused: names are copied into markers/violations."""
    return safety.token_shaped(s)                        # loose set (glued tokens included), one implementation


def compile_rules(extra=None):
    """Builtin rules + extra [{name, pattern}] from config (`secrets.rules`). Raises ValueError on a bad rule."""
    out = [(n, re.compile(p)) for n, p in BUILTIN_RULES]
    for r in extra or []:
        if not (isinstance(r, dict) and isinstance(r.get("name"), str) and isinstance(r.get("pattern"), str)):
            raise ValueError("secrets.rules entries must be {name, pattern} strings")
        if not RULE_NAME_RE.match(r["name"]) or _builtin_hit(r["name"]):
            raise ValueError("secrets.rules[%s]: rule name must be 1-40 of A-Z a-z 0-9 . _ - and not token-shaped"
                             % _opaque(r["name"]))
        why = complexity_problem(r["pattern"])
        if why:
            raise ValueError("secrets.rules[%s]: rejected pattern: %s" % (_opaque(r["name"]), _opaque(why)))
        try:
            out.append((r["name"], re.compile(r["pattern"])))
        except re.error as ex:
            raise ValueError("secrets.rules[%s]: bad-pattern (does not compile)" % _opaque(r["name"]))
    return out


def _token(rule, matched):
    return "[REDACTED:%s:%s]" % (rule, hashlib.sha256(matched.encode("utf-8", "replace")).hexdigest()[:8])


def redact_text(text, rules=None):
    """-> (redacted_text, [{"rule", "sha8"}...]). Overlapping matches are UNIONED: the whole union span is redacted (one token,
    named after the earliest-listed rule, so built-ins win ties) and EVERY match is still reported as a finding, so an appended
    rule can never shrink what a built-in rule would have covered. Never returns a matched value."""
    rules = rules if rules is not None else compile_rules()
    spans, custom = [], []
    for pri, (name, rx) in enumerate(rules):
        if not _is_builtin(name, rx):
            custom.append((pri, rx.pattern))
            continue
        for m in rx.finditer(text):
            if m.end() > m.start():
                spans.append((m.start(), m.end(), pri, name))
    if custom and text:                           # untrusted rules: bounded subprocess; raises RegexBudgetExceeded
        for s_, e_, pri in _bounded_spans(text, custom):
            spans.append((s_, e_, pri, rules[pri][0]))
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0]), s[2]))
    found = [{"rule": n, "sha8": hashlib.sha256(text[s:e].encode("utf-8", "replace")).hexdigest()[:8]} for s, e, _, n in spans]
    merged = []                                   # [start, end, best_pri, best_name]
    for s, e, pri, name in spans:
        if merged and s < merged[-1][1]:
            m = merged[-1]
            m[1] = max(m[1], e)
            if pri < m[2]:
                m[2], m[3] = pri, name
        else:
            merged.append([s, e, pri, name])
    out, pos = [], 0
    for s, e, _, name in merged:
        out.append(text[pos:s])
        out.append(_token(name, text[s:e]))
        pos = e
    out.append(text[pos:])
    return "".join(out), found


def scan_text(text, rules=None):
    return redact_text(text, rules)[1]


def _write_atomic(path, data):
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:
        mode = None
    safety.write_atomic(path, data, mode)


def scan_files(paths, rules=None, redact=True):
    """Scan files; with redact=True rewrite each file that has hits (atomically). -> {"findings": [{"file", "rule", "sha8"}],
    "skipped": [file...], "unscanned": [{"file","reason"}], "changed": [file...]}. Files over MAX_SCAN_BYTES, unreadable or non-regular
    are reported as skipped/unscanned (callers fail closed)."""
    rules = rules if rules is not None else compile_rules()
    res = {"findings": [], "skipped": [], "changed": [], "unscanned": []}

    def unscanned(p, why):                        # fail closed: callers deny on any skipped entry under deny-on-detect
        res["skipped"].append(p)
        res["unscanned"].append({"file": p, "reason": why})

    for p in paths:
        try:
            if not os.path.isfile(p):
                if os.path.lexists(p):
                    unscanned(p, "not-a-regular-file")
                continue
            if os.path.getsize(p) > MAX_SCAN_BYTES:
                unscanned(p, "too-large")
                continue
            with open(p, "rb") as fh:
                raw = fh.read()
        except OSError:
            unscanned(p, "unreadable")
            continue
        text = raw.decode("utf-8", "replace")
        try:
            new, found = redact_text(text, rules)
        except RegexBudgetExceeded as ex:
            unscanned(p, str(ex))
            continue
        for f in found:
            res["findings"].append({"file": p, "rule": f["rule"], "sha8": f["sha8"]})
        if found and redact:
            try:
                _write_atomic(p, new.encode("utf-8"))
            except OSError:                       # unredacted content stays on disk: that is an unscanned/unredacted violation
                unscanned(p, "redaction-failed")
                continue
            res["changed"].append(p)
    return res


# ---------------------------------------------------------------------------------------------- ONE redaction choke point (F02)
def custom_rules_for(cfg):
    """The operator's custom `secrets.rules` as compiled (name, regex) pairs, when secret handling is on (policy.secrets_policy is not
    off; an unknown spelling counts as the strictest mode). [] when none/off/unusable (an unusable set is reported by secret_scan)."""
    cfg = cfg if isinstance(cfg, dict) else {}
    pol = cfg.get("policy") if isinstance(cfg.get("policy"), dict) else {}
    raw = pol.get("secrets_policy") or "off"
    if isinstance(raw, str) and normalize_mode(raw) == "off":
        return []
    sec = cfg.get("secrets") if isinstance(cfg.get("secrets"), dict) else {}
    extra = sec.get("rules")
    if not extra:
        return []
    try:
        return [(n, rx) for n, rx in compile_rules(extra) if not _is_builtin(n, rx)]
    except (ValueError, TypeError):
        return []


MAX_CUSTOM_TEXT = 262144


def redact_deep(o, custom=None):
    """THE redaction choke point for persisted JSON-like documents: every string (values AND dict keys) goes through the built-in
    loose rule set (safety.redact_deep) AND the operator's custom rules (`custom` from custom_rules_for). Custom rules run in ONE
    bounded subprocess for the whole document; if that matcher fails or times out the custom rules are skipped for that document
    (built-in rules still apply; secret_scan reports the same failure as an unscanned artifact, KNOWN-LIMITATIONS 15). Never mutates its input."""
    if not custom:
        return safety.redact_deep(o)
    texts, stack = set(), [o]
    while stack:
        x = stack.pop()
        if isinstance(x, str):
            texts.add(x)
        elif isinstance(x, dict):
            stack.extend(x.keys())
            stack.extend(x.values())
        elif isinstance(x, (list, tuple)):
            stack.extend(x)
    order = sorted(t for t in texts if t and len(t) <= MAX_CUSTOM_TEXT)
    mapping = {}
    try:
        spans = _bounded_spans_many(order, [(i, rx.pattern) for i, (_, rx) in enumerate(custom)]) if order else []
        for t, sp in zip(order, spans):
            if not sp:
                continue
            sp = sorted((a, b, i) for a, b, i in sp)
            out, pos = [], 0
            for a, b, i in sp:
                if a < pos:
                    pos = max(pos, b)
                    continue
                out.append(t[pos:a])
                out.append(_token(custom[i][0], t[a:b]))
                pos = b
            out.append(t[pos:])
            mapping[t] = "".join(out)
    except RegexBudgetExceeded:
        mapping = {}       # matcher failed/timed out: custom rules cannot be applied to this document (built-in rules still are); see KNOWN-LIMITATIONS 15

    def walk(x):
        if isinstance(x, str):
            return mapping.get(x, x)
        if isinstance(x, dict):
            return {walk(k) if isinstance(k, str) else k: walk(v) for k, v in x.items()}
        if isinstance(x, (list, tuple)):
            return [walk(v) for v in x]
        return x
    return safety.redact_deep(walk(o))
