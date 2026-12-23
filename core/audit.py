"""Append-only, hash-chained audit log (JSONL). stdlib only.

Layout (under <state dir>/audit/): `audit.jsonl` (current segment), `audit.NNNNNN.jsonl` (rotated segments, oldest = lowest),
`HEAD` (last seq + hash, the tail anchor). Each line is one JSON object:
  {"seq", "ts", "event", "run", "data", "prev"}   prev = sha256 hex of the PREVIOUS line's exact bytes (genesis = 64 zeros)
Editing, deleting, inserting or reordering any line breaks the next line's `prev`; truncating the tail is caught by HEAD;
removing a middle segment breaks the chain at the segment boundary. `verify()` walks segments oldest first.
Events: start, send, cancel, denial, violation, finish, config-resolution. Content rule: NO message text and no secrets: `data`
is filtered to an allowlist of short scalar fields and every string is passed through the secret redactor. Writers take an
exclusive flock; one append = one O_APPEND write.
Retention (0.12.0): `compact()` prunes the oldest ROTATED segments (never the current one) and records `audit.checkpoint.json`: one
line {"seq","hash","pruned_lines","pruned_segments","ts","prev_checkpoint"} where seq/hash = the last pruned line, i.e. the chain
head before the first surviving line. `verify()` then requires the first surviving line to continue exactly from it, so a
compacted log verifies in --strict mode too; removing segments WITHOUT a checkpoint stays a warning/strict error.
Honest limit: the chain proves integrity against edits that do not rewrite the whole file AND the HEAD. Whoever can write the
audit dir can rebuild a consistent chain. Publish `kit-audit head` to storage the run user cannot write (docs/SECURITY-MODEL.md)."""
import calendar
import fcntl
import glob
import hashlib
import json
import os
import re
import time

from core import safety
from core import secrets as kit_secrets

GENESIS = "0" * 64
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
EVENTS = ("start", "send", "cancel", "denial", "violation", "finish", "config-resolution", "hook-decision", "gc", "compact")
# allowlist of data fields: short scalars / short scalar lists only. Anything else (e.g. free text) is dropped.
DATA_FIELDS = ("adapter", "tier", "model", "provider", "sandbox", "state", "outcome", "code", "codes", "stage", "rule", "rules",
               "count", "round", "parent", "config_sha256", "layers", "relaxation_attempts", "keys", "exit_code", "file", "actor", "hook", "tool", "phase", "decision", "failure", "fail_mode")
MAX_STR = 120
SAFE_RE = re.compile(r"^[A-Za-z0-9 ._:/@+=,\[\]#-]*$")
SEG_RE = re.compile(r"^audit\.(\d{6})\.jsonl$")
CHECKPOINT = "audit.checkpoint.json"
_REDACT_RULES = None


def audit_dir(root):
    return os.path.join(root, "audit")


def _rules():
    global _REDACT_RULES
    if _REDACT_RULES is None:
        _REDACT_RULES = kit_secrets.compile_rules()
    return _REDACT_RULES


def _clean_scalar(v):
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, (int, float)):
        return v if safety.finite_number(v) else None     # NaN/Infinity never reach the JSON log
    if isinstance(v, str):
        s = safety.safe_text(v, MAX_STR)                  # redact the WHOLE string, THEN truncate (M7)
        return s if SAFE_RE.match(s) else "[unsafe-chars-dropped]"
    return None


def _clean_run(run):
    """Value-free run identifier: grammar-valid AND matching no secret rule stays readable; a token-shaped id becomes run-<sha8>."""
    if run is None:
        return None
    if not isinstance(run, str) or not re.match(r"^[A-Za-z0-9._-]{1,128}\Z", run):
        return "[bad-name]"
    return safety.redact_identifier(run, maxlen=128, prefix="run")


def clean_data(data):
    out = {}
    for k in DATA_FIELDS:
        if k not in (data or {}):
            continue
        v = data[k]
        if isinstance(v, (list, tuple)):
            out[k] = [_clean_scalar(x) for x in list(v)[:32] if not isinstance(x, (dict, list, tuple))]  # trunc-ok: list length cap
        elif isinstance(v, dict):
            continue
        else:
            out[k] = _clean_scalar(v)
    return out


def line_hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _segments(d):
    rot = sorted(f for f in os.listdir(d) if SEG_RE.match(f)) if os.path.isdir(d) else []
    cur = ["audit.jsonl"] if os.path.isfile(os.path.join(d, "audit.jsonl")) else []
    return [os.path.join(d, f) for f in rot + cur]


def _last_line(path):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            n = f.tell()
            f.seek(max(0, n - 65536))
            lines = f.read().split(b"\n")
    except OSError:
        return None
    lines = [l for l in lines if l]
    return lines[-1] if lines else None


def _int(v):
    return type(v) is int and 0 <= v < safety.MAX_INT


def _loads(raw):
    """json.loads that never raises anything but ValueError (RecursionError on a deeply nested line is the same 'unparseable')."""
    try:
        return json.loads(raw)
    except (ValueError, RecursionError) as ex:
        raise ValueError("unparseable") from ex


def _parse_entry(raw):
    """F13: the ONE type-total parse of an audit line -> entry dict with int `seq` >= 1 and str `prev`, or None (any other shape)."""
    try:
        e = _loads(raw)
    except ValueError:
        return None
    if isinstance(e, dict) and _int(e.get("seq")) and e["seq"] >= 1 and isinstance(e.get("prev"), str):
        return e
    return None


def read_head(d):
    """-> {"seq": int, "hash": str} | None (no HEAD file) | {"_bad": True} (unreadable or any other shape). Never raises."""
    try:
        raw = open(os.path.join(d, "HEAD"), "rb").read()
    except FileNotFoundError:
        return None
    except OSError:
        return {"_bad": True}
    try:
        h = _loads(raw)
    except ValueError:
        return {"_bad": True}
    if isinstance(h, dict) and _int(h.get("seq")) and isinstance(h.get("hash"), str):
        return {"seq": h["seq"], "hash": h["hash"]}
    return {"_bad": True}


def _check_terminated(d, path):
    """F14: the current segment must end with a newline. A missing final newline is NOT a crash gap (one append = one write of
    line+newline): appending would concatenate the next entry onto the unterminated line, so it is tamper evidence."""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            if f.tell() == 0:
                return
            f.seek(-1, os.SEEK_END)
            ok = f.read(1) == b"\n"
    except OSError:
        return
    if not ok:
        msg = "%s: last line is not newline-terminated; refusing to append (tail truncated or edited)" % os.path.basename(path)
        _record_tamper(d, msg)
        raise AuditTamperError(msg)


def _write_head(d, seq, h):
    safety.write_atomic(os.path.join(d, "HEAD"), json.dumps({"seq": seq, "hash": h}).encode())


class AuditTamperError(Exception):
    """The current log tail does not match HEAD (not a crash gap): evidence was altered. Recorded in audit/TAMPER."""


TAMPER = "TAMPER"


def _record_tamper(d, reason):
    try:
        with open(os.path.join(d, TAMPER), "a") as f:
            f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "reason": reason}, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass


def _genesis_only(d, last, seq, prev):
    """True when the whole log is exactly ONE genesis entry (seq 1, prev = genesis) with no checkpoint: the only state a crash between
    the first line write and the first HEAD write can leave (R10). Anything else without a HEAD is tampering."""
    if seq != 1 or prev != GENESIS or os.path.exists(os.path.join(d, CHECKPOINT)):
        return False
    n = 0
    for sp in _segments(d):
        n += sum(1 for l in open(sp, "rb").read().split(b"\n") if l)
    return n == 1


def _check_tail(d, last):
    """Under the append lock: the tail line must match HEAD, else AuditTamperError (recorded, chain NOT advanced). The one
    benign gap is a crash between the line write and the HEAD write: tail == HEAD.seq+1 and its prev == HEAD.hash."""
    e = _parse_entry(last)
    seq, prev = (e["seq"], e["prev"]) if e else (None, None)
    head = read_head(d)
    if head is None:
        if _genesis_only(d, last, seq, prev):
            return                                       # R10: crash between the FIRST entry and the first HEAD: a recoverable gap, the next append writes HEAD
        msg = "HEAD missing/unreadable while the log has entries"
        _record_tamper(d, msg)
        raise AuditTamperError(msg)
    if head.get("_bad"):
        msg = "HEAD missing/unreadable while the log has entries"
        _record_tamper(d, msg)
        raise AuditTamperError(msg)
    hs, hh = head["seq"], head["hash"]
    if seq is not None and seq == hs and line_hash(last) == hh:
        return
    if seq is not None and seq == hs + 1 and prev == hh:
        return                                           # crash gap: append completed, HEAD update did not
    msg = "log tail (seq %s) does not match HEAD (seq %s): tail edited or HEAD stale" % (seq, hs)
    _record_tamper(d, msg)
    raise AuditTamperError(msg)


def _alias_pairs(d):
    """[(current_path, rotated_path)] where audit.jsonl and a rotated segment are the SAME inode: the footprint of a rotation
    interrupted between link() and unlink() (R09)."""
    cur = os.path.join(d, "audit.jsonl")
    try:
        c = os.stat(cur)
    except OSError:
        return []
    out = []
    for f in sorted(x for x in os.listdir(d) if SEG_RE.match(x)):
        try:
            r = os.stat(os.path.join(d, f))
        except OSError:
            continue
        if (r.st_dev, r.st_ino) == (c.st_dev, c.st_ino):
            out.append((cur, os.path.join(d, f)))
    return out


def _heal_aliases(d):
    """Deterministic repair (under the lock): the rotated name is canonical, the stale current name is removed. The rotation then counts as complete."""
    for cur, rot in _alias_pairs(d):
        os.unlink(cur)
        safety._fsync_dir(d)


def _last_segment_line(d):
    """Last line of the current segment, else of the newest non-empty rotated segment, else None."""
    cur = os.path.join(d, "audit.jsonl")
    last = _last_line(cur)
    if last is not None:
        return last
    for f in sorted((x for x in os.listdir(d) if SEG_RE.match(x)), reverse=True):
        last = _last_line(os.path.join(d, f))
        if last is not None:
            return last
    return None


def append(root, event, run=None, data=None, max_bytes=None, now=None):
    """Append one event. Never raises on a content problem (audit must not break a run); returns the entry."""
    d = audit_dir(root)
    safety.makedirs_durable(d)
    cur = os.path.join(d, "audit.jsonl")
    with open(os.path.join(d, ".lock"), "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        _heal_aliases(d)                                 # R09: an interrupted rotation is repaired before anything is appended
        _check_terminated(d, cur)                        # F14
        last = _last_segment_line(d)                     # R08: the base is the REAL tail (current or last rotated segment), validated against HEAD
        if last is not None:
            _check_tail(d, last)
            e = _parse_entry(last)
            if e is None:                                # _check_tail only passes an unparseable tail in the genesis-gap case, which needs seq 1: unreachable, but total
                raise AuditTamperError("log tail is not a valid audit entry")
            prev, seq = line_hash(last), e["seq"] + 1
        else:                                            # no segment at all: continue from HEAD (compacted/legacy) or genesis
            head = read_head(d)
            if head is None:
                prev, seq = GENESIS, 1
            elif head.get("_bad"):
                _record_tamper(d, "HEAD unreadable and no segment to continue from")
                raise AuditTamperError("HEAD unreadable and no segment to continue from")
            else:
                prev, seq = head["hash"], head["seq"] + 1
        entry = {"seq": seq, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if now is None else now)),
                 "event": event if event in EVENTS else "violation", "run": _clean_run(run),
                 "data": clean_data(data), "prev": prev}
        raw = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()
        created = not os.path.exists(cur)
        fd = os.open(cur, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            os.write(fd, raw + b"\n")
            os.fsync(fd)
        finally:
            os.close(fd)
        if created:
            safety._fsync_dir(d)                         # F17: the new directory entry of audit.jsonl itself
        _write_head(d, seq, line_hash(raw))
        if os.path.getsize(cur) >= (max_bytes or DEFAULT_MAX_BYTES):
            rotate(root, _locked=True)
    return entry


def _rotate_locked(d):
    _heal_aliases(d)                                     # R09
    cur = os.path.join(d, "audit.jsonl")
    if not os.path.isfile(cur):
        return None
    _check_terminated(d, cur)                            # F14
    last = _last_line(cur)
    if last is not None:                                 # R08: validate (and heal an ordinary append->HEAD crash gap) BEFORE closing the segment;
        _check_tail(d, last)                             # a real mismatch refuses the rotation with AuditTamperError instead of continuing from a stale HEAD
        e = _parse_entry(last)
        if e is None:
            raise AuditTamperError("current segment tail is unparseable; refusing to rotate")
        _write_head(d, e["seq"], line_hash(last))
    idx = max([int(SEG_RE.match(f).group(1)) for f in os.listdir(d) if SEG_RE.match(f)] or [0]) + 1
    while True:                                          # no-clobber: link() fails if the name exists, so a segment is never overwritten
        dst = os.path.join(d, "audit.%06d.jsonl" % idx)
        try:
            os.link(cur, dst)
            break
        except FileExistsError:
            idx += 1
    os.unlink(cur)
    safety._fsync_dir(d)
    return dst


def rotate(root, _locked=False):
    """Close the current segment: audit.jsonl -> audit.NNNNNN.jsonl. Takes the audit lock (shared with append/compact) unless the
    caller already holds it; destination names are unique and never overwrite. The next append continues the chain from HEAD."""
    d = audit_dir(root)
    if _locked:
        return _rotate_locked(d)
    if not os.path.isdir(d):
        return None
    with open(os.path.join(d, ".lock"), "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        return _rotate_locked(d)


def read_checkpoint(d):
    """-> checkpoint dict (+ `_line_hash`) | None (absent) | {"_bad": True} (unreadable or any other shape). Never raises."""
    try:
        raw = open(os.path.join(d, CHECKPOINT), "rb").read()
    except OSError:
        return None
    try:
        cp = _loads(raw)
    except ValueError:
        return {"_bad": True}
    if not (isinstance(cp, dict) and _int(cp.get("seq")) and isinstance(cp.get("hash"), str)):
        return {"_bad": True}
    for k in ("pruned_lines", "pruned_segments"):
        if k in cp and not _int(cp[k]):
            return {"_bad": True}
    cp["_line_hash"] = line_hash(raw.rstrip(b"\n"))
    return cp


def _seg_bounds(path):
    """(first_ts, last_ts, last_seq, last_line_hash, nlines) of one segment file; ts as epoch seconds (None if unparseable)."""
    first = last = None
    n = 0
    for raw in open(path, "rb").read().split(b"\n"):
        if raw:
            n += 1
            if first is None:
                first = raw
            last = raw
    if last is None:
        return None
    le = _parse_entry(last)
    if le is None or not isinstance(le.get("ts"), str):
        return None
    try:
        t = calendar.timegm(time.strptime(le["ts"], "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, OverflowError):
        return None
    return {"last_ts": t, "last_seq": le["seq"], "last_hash": line_hash(last), "lines": n}


def compact(root, keep_days, dry_run=False, now=None):
    """Prune the oldest rotated segments whose LAST entry is older than keep_days. Only a contiguous oldest-first prefix is
    removed and the current segment is never touched. A checkpoint recording the chain head at the cut is written (atomically)
    BEFORE any segment is deleted, so an interrupted compact still verifies (verify skips lines the checkpoint covers) and a
    re-run finishes the job. -> {"pruned": [names], "lines": n, "checkpoint": {...}|None}."""
    d = audit_dir(root)
    out = {"pruned": [], "lines": 0, "checkpoint": None}
    if not os.path.isdir(d) or not keep_days or keep_days <= 0:
        return out
    cutoff = (time.time() if now is None else now) - keep_days * 86400
    with open(os.path.join(d, ".lock"), "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        old = read_checkpoint(d)
        if old and old.get("_bad"):
            return dict(out, error="checkpoint unreadable; refusing to compact (run kit-audit verify)")
        v = verify(root, strict=True, _locked=True)      # whole chain INCLUDING the first-segment anchor, under the lock
        if v["errors"]:
            return dict(out, error="audit chain does not verify (%d error(s), first: %s); refusing to compact or advance the checkpoint"
                        % (len(v["errors"]), v["errors"][0]))
        rot = sorted(f for f in os.listdir(d) if SEG_RE.match(f))
        prefix, last = [], None
        for f in rot:
            b = _seg_bounds(os.path.join(d, f))
            if b is None or b["last_ts"] >= cutoff:
                break
            prefix.append((f, b))
            last = b
        if prefix and not os.path.isfile(os.path.join(d, "audit.jsonl")) and len(prefix) == len(rot):
            prefix.pop()                                # never leave the log without any segment (verify needs a tail)
            last = _seg_bounds(os.path.join(d, prefix[-1][0])) if prefix else None
        if not prefix:
            return out
        out["pruned"] = [f for f, _ in prefix]
        out["lines"] = sum(b["lines"] for _, b in prefix)
        if dry_run:
            return out
        cp = {"seq": last["last_seq"], "hash": last["last_hash"], "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if now is None else now)),
              "pruned_lines": (old or {}).get("pruned_lines", 0) + out["lines"],
              "pruned_segments": (old or {}).get("pruned_segments", 0) + len(prefix),
              "prev_checkpoint": (old or {}).get("_line_hash", GENESIS)}
        safety.write_atomic(os.path.join(d, CHECKPOINT), (json.dumps(cp, sort_keys=True, separators=(",", ":")) + "\n").encode())
        for f, _ in prefix:
            os.unlink(os.path.join(d, f))
        out["checkpoint"] = cp
    return out


def verify(root, strict=False, _locked=False):
    """Takes the audit lock SHARED (best effort: a read-only audit dir is verified unlocked) so it never observes the transient
    link()/unlink() window of a rotation; compact() passes _locked=True because it already holds the exclusive lock."""
    d = audit_dir(root)
    if _locked or not os.path.isdir(d):
        return _verify(root, strict)
    try:
        lk = open(os.path.join(d, ".lock"), "a")
    except OSError:
        return _verify(root, strict)
    with lk:
        try:
            fcntl.flock(lk, fcntl.LOCK_SH)
        except OSError:
            pass
        return _verify(root, strict)


def _verify(root, strict=False):
    """-> {"ok", "lines", "segments", "errors": [...], "warnings": [...], "head": {"seq","hash"}|None}.
    Checks: JSON per line, seq contiguous, prev chain (also across segments), HEAD matches the real tail.
    A first segment that does not start at genesis (older segments pruned) is a warning, an error with strict=True."""
    d = audit_dir(root)
    res = {"ok": True, "lines": 0, "segments": 0, "errors": [], "warnings": [], "head": None}
    segs = _segments(d)
    aliases = _alias_pairs(d)
    if aliases:                                          # R09: one file under two names must never be counted twice
        res["errors"].append("%s and %s are the same file (rotation interrupted between link and unlink); the next append/rotate repairs it by removing %s"
                             % (os.path.basename(aliases[0][0]), os.path.basename(aliases[0][1]), os.path.basename(aliases[0][0])))
        segs = [x for x in segs if x != aliases[0][0]]
    if not segs:
        res["errors"].append("no audit log in %s" % d)
        res["ok"] = False
        return res
    exp_prev, exp_seq, last_hash, first, last_prev = None, None, None, True, None
    cp = read_checkpoint(d)
    if cp and cp.get("_bad"):
        res["errors"].append("%s unreadable" % CHECKPOINT)
        cp = None
    if cp:
        res["checkpoint"] = {"seq": cp["seq"], "pruned_lines": cp.get("pruned_lines")}
        exp_prev, exp_seq, last_hash, first = cp["hash"], cp["seq"] + 1, cp["hash"], False
    for sp in segs:
        res["segments"] += 1
        data = open(sp, "rb").read()
        if data and not data.endswith(b"\n"):
            res["errors"].append("%s: last line is not newline-terminated (partial write or truncation)" % os.path.basename(sp))
        for i, raw in enumerate(l for l in data.split(b"\n") if l):
            where = "%s:%d" % (os.path.basename(sp), i + 1)
            e = _parse_entry(raw)
            seq, prev = (e["seq"], e["prev"]) if e else (None, None)
            if e is None:
                res["errors"].append("%s: unparseable line" % where)
                exp_prev = None
                last_hash = line_hash(raw)
                continue
            if cp and seq <= cp["seq"]:               # already covered by the checkpoint (interrupted compact left it behind)
                if seq == cp["seq"] and line_hash(raw) != cp["hash"]:
                    res["errors"].append("%s: line at checkpoint seq %s does not match the checkpoint hash" % (where, seq))
                continue
            if first:
                first = False
                if prev != GENESIS:
                    (res["errors"] if strict else res["warnings"]).append("log starts at seq %s with a non-genesis prev (older segments pruned or removed)" % seq)
            else:
                if exp_seq is not None and seq != exp_seq:
                    res["errors"].append("%s: seq %s, expected %s (line removed, inserted or reordered)" % (where, seq, exp_seq))
                if exp_prev is not None and prev != exp_prev:
                    res["errors"].append("%s: hash chain broken (previous line or segment altered/removed)" % where)
            exp_prev, exp_seq, last_hash, last_prev = line_hash(raw), seq + 1, line_hash(raw), prev
            res["lines"] += 1
    if os.path.isfile(os.path.join(d, TAMPER)):
        res["errors"].append("%s file present: an append detected tail/HEAD mismatch (see %s)" % (TAMPER, TAMPER))
    head = read_head(d)
    if head is None:
        if exp_seq == 2 and last_prev == GENESIS and res["lines"] == 1 and not cp:     # R10: crash between the first entry and the first HEAD
            msg = "crash gap: the only entry (genesis, seq 1) has no HEAD yet; the next append writes it"
            (res["errors"] if strict else res["warnings"]).append(msg)
        else:
            res["errors"].append("HEAD missing or unreadable (tail anchor)")
    elif head.get("_bad"):
        res["errors"].append("HEAD missing or unreadable (tail anchor)")
    else:
        res["head"] = head
        gap = (exp_seq is not None and head["seq"] == exp_seq - 2 and last_prev == head["hash"])
        if gap:                                          # genuine crash gap: tail is exactly HEAD+1 and chains from HEAD (docs/SECURITY-MODEL.md "Crash gap")
            msg = "crash gap: the log tail (seq %s) is one entry ahead of HEAD (seq %s) and chains from it; the next append heals it" % (exp_seq - 1, head["seq"])
            (res["errors"] if strict else res["warnings"]).append(msg)   # strict cannot distinguish it from a deliberately stale HEAD: it fails
        elif exp_seq is None or head["seq"] != exp_seq - 1 or head["hash"] != last_hash:
            res["errors"].append("HEAD does not match the log tail (tail truncated or HEAD edited): HEAD seq %s, log tail seq %s" % (head["seq"], (exp_seq - 1) if exp_seq else None))
    res["ok"] = not res["errors"]
    return res


def read(root, n=None):
    out = []
    for sp in _segments(audit_dir(root)):
        for raw in open(sp, "rb").read().split(b"\n"):
            if raw:
                e = _parse_entry(raw)
                if e is not None:
                    out.append(e)
    return out[-n:] if n else out


def safe_append(root, event, run=None, data=None, max_bytes=None):
    """append() that swallows OS errors (a full disk must not kill a run); returns None on failure."""
    try:
        return append(root, event, run, data, max_bytes)
    except (OSError, AuditTamperError):                  # tamper is already recorded in audit/TAMPER; verify reports it
        return None
