"""Autonomy layer B4: the evidence store (docs/autonomy/B4-DECISIONS.md, EVIDENCE.md, ADVISOR-REVIEW.md section 4 and I4-I7).

Write path: a capture_* function OBSERVES the content and its provenance (git rev-parse + git show for a repo, the resolved path for a file,
the tool layer's HTTP response for a URL, the run id for a run's own output) and returns a sealed Captured; Store.put(captured) computes
`evidence_id = "ev-" + sha256(content)[:16]` and accepts nothing else: no caller id, no provenance dict (E1). Layout (E2): content-addressed
blobs `<root>/objects/<sha256>` (linked into place, never overwritten) + an append-only, hash-chained `<root>/index.jsonl`, one observation
per line. One id has one kind; re-capturing the same bytes adds an observation (E3).

Read path: resolve(id) -> item|None (re-hashes the blob: an edited blob stops resolving), require_resolvable(ids), kind_of(id),
is_tainted(id), is_self_grounded(id, goal). Pure checkers over a store: satisfied/gaps (kind, freshness, no self-grounding), claim_errors (quote-anchored citations),
justification_errors / deliverable_errors (unverified claims, share bound), plan_step_errors (taint, I5), copies_evidence (I6/I7), and the
template builders role_purpose / escalation_question. capture_action_descriptor is the gate's own capture (H1-DECISIONS.md D2). Thresholds are PROPOSED values (B9 tunes them)."""
import copy
import datetime
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import time
import unicodedata

from core import schema_check

ID_RX = re.compile(r"^ev-[0-9a-f]{16}\Z")
KIND_RX = re.compile(r"^[a-z][a-z0-9_]{0,63}\Z")
GOAL_RX = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
SHA_RX = re.compile(r"^([0-9a-f]{40}|[0-9a-f]{64})\Z")
QUOTE_MAX = 300                 # raw characters (ADVISOR-REVIEW.md 4.5)
QUOTE_MIN = 12                  # normalized characters, PROPOSED (E8)
UNVERIFIED_SHARE_MAX = 0.20     # PROPOSED (E9)
FUTURE_SKEW_S = 300             # PROPOSED (E5)
COPY_WINDOW = 24                # PROPOSED (E6)
BINDING_EPOCH = 1               # decision records carrying `evidence_binding` (H1B-DECISIONS.md B1) must resolve; earlier ones are legacy
BINDING_MAX = 256               # distinct ids one binding holds (decision-log.schema.json evidence_binding.content_sha256 maxItems)
RACY_NS = 2 * 10 ** 9           # H1c C2: a blob identity is cached only when its mtime and ctime are older than the hash start by more
PRE_EPOCH = object()            # check_bindings marker for a record written before the epoch (H1C-DECISIONS.md C4); JSON cannot make it
_SEAL = object()
_TS = "%Y-%m-%dT%H:%M:%SZ"


class UnresolvedEvidence(ValueError):
    """Raised by require_resolvable; `ids` lists the offending values (escaped in the message, never interpreted)."""

    def __init__(self, ids):
        self.ids = list(ids)
        # trunc-ok: message lists at most 10 escaped ids; the full list is in .ids
        super().__init__("evidence id(s) do not resolve: %s" % json.dumps([str(i)[:80] for i in self.ids[:10]], ensure_ascii=True))


class Captured:
    """A content + provenance pair observed by a capture_* function. Only values carrying the module seal are accepted by Store.put."""

    __slots__ = ("content", "kind", "provenance", "_seal")

    def __init__(self, content, kind, provenance, seal=None):
        self.content, self.kind, self.provenance, self._seal = content, kind, provenance, seal


def _clock(clock):
    return (clock or (lambda: datetime.datetime.now(datetime.timezone.utc)))()


def _ts(dt):
    return dt.astimezone(datetime.timezone.utc).strftime(_TS)


def _kind(kind):
    if not (isinstance(kind, str) and KIND_RX.match(kind)):
        raise ValueError("kind must be snake_case ^[a-z][a-z0-9_]{0,63}$")
    return kind


def _bytes(content):
    if not isinstance(content, (bytes, bytearray)) or not content:
        raise ValueError("content must be non-empty bytes")
    return bytes(content)


def _prov(source_type, locator, revision, trust, clock, http_status=None, derived_from_run=None, derived_from=()):
    return {"source_type": source_type, "locator": locator, "revision": revision, "http_status": http_status,
            "retrieved_at": _ts(_clock(clock)), "trust": trust, "derived_from_run": derived_from_run, "derived_from": list(derived_from)}


def _sealed(content, kind, prov):
    return Captured(_bytes(content), _kind(kind), prov, seal=_SEAL)


def _git(repo, *args, binary=False):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "LC_ALL": "C"}
    r = subprocess.run(["git", "-C", repo, "--no-pager"] + list(args), capture_output=True, env=env, timeout=30)
    if r.returncode != 0:
        raise ValueError("git failed in the capture repo (no commit, unknown path or not a repository)")
    return r.stdout if binary else r.stdout.decode().strip()


def capture_repo(repo, relpath, kind, rev="HEAD", clock=None):
    """Repo item: the commit is resolved by git (full sha, REQUIRED) and the bytes are read FROM that commit (`git show <sha>:<path>`),
    so the revision binds the content; working-tree edits are not evidence. trust = internal."""
    _kind(kind)
    if not (isinstance(relpath, str) and relpath and not relpath.startswith("/") and ".." not in relpath.split("/") and "\0" not in relpath):
        raise ValueError("relpath must be a relative path inside the repo")
    if not (isinstance(rev, str) and rev and not rev.startswith("-")):
        raise ValueError("bad revision")
    sha = _git(repo, "rev-parse", "--verify", "--end-of-options", rev + "^{commit}")
    if not SHA_RX.match(sha):
        raise ValueError("repo item needs a full commit sha")
    data = _git(repo, "show", "%s:%s" % (sha, relpath), binary=True)
    top = _git(repo, "rev-parse", "--show-toplevel")
    return _sealed(data, kind, _prov("repo", "%s:%s" % (os.path.realpath(top), relpath), sha, "internal", clock))


def _under(path, roots):
    return any(path == r or path.startswith(r.rstrip("/") + "/") for r in (os.path.realpath(x) for x in roots))


def capture_file(path, kind, internal_roots=(), clock=None):
    """File item: locator = resolved path, revision = sha256:<hex> of the bytes; internal only under a harness-given internal root."""
    _kind(kind)
    real = os.path.realpath(path)
    with open(real, "rb") as f:
        data = f.read()
    trust = "internal" if _under(real, internal_roots) else "external"
    return _sealed(data, kind, _prov("file", real, "sha256:" + hashlib.sha256(data).hexdigest(), trust, clock))


def capture_http(url, status, headers, body, kind, clock=None):
    """URL item from the tool layer's fetch response. Always external; a non-2xx status is refused; revision = ETag or null."""
    _kind(kind)
    if not (isinstance(url, str) and re.match(r"^https?://[^\s]+\Z", url)):
        raise ValueError("url must be http(s) without whitespace")
    if isinstance(status, bool) or not isinstance(status, int) or not 200 <= status <= 299:
        raise ValueError("only a 2xx response is evidence")
    etag = None
    for k, v in (headers or {}).items():
        if isinstance(k, str) and k.lower() == "etag" and isinstance(v, str):
            # trunc-ok: ETag is an opaque validator; bounded so a hostile header cannot bloat the index
            etag = v[:200]
    return _sealed(body, kind, _prov("url", url, etag, "external", clock, http_status=status))


def capture_dataset(name, snapshot, content, kind, internal_datasets=(), clock=None):
    """Dataset item: snapshot REQUIRED (revision); internal only when the harness lists the dataset name as internal."""
    _kind(kind)
    if not (isinstance(name, str) and name.strip() and isinstance(snapshot, str) and snapshot.strip()):
        raise ValueError("dataset needs a name and a snapshot")
    trust = "internal" if name in set(internal_datasets) else "external"
    return _sealed(content, kind, _prov("dataset", name, snapshot, trust, clock))


def capture_run_output(store, goal_id, run_id, content, kind, derived_from=(), clock=None):
    """A run's own output: derived_from_run = goal_id (never satisfies that goal, E3/C). `derived_from` = the evidence ids the run read
    (supplied by the harness); every one must resolve, and taint flows from them (E6)."""
    _kind(kind)
    if not (isinstance(goal_id, str) and GOAL_RX.match(goal_id)):
        raise ValueError("bad goal_id")
    if not (isinstance(run_id, str) and run_id.strip()):
        raise ValueError("bad run_id")
    ids = list(derived_from)
    store.require_resolvable(ids)
    data = _bytes(content)
    return _sealed(data, kind, _prov("run_record", run_id, "sha256:" + hashlib.sha256(data).hexdigest(), "internal", clock,
                                     derived_from_run=goal_id, derived_from=sorted(set(ids))))


ACTION_DESCRIPTOR = "action_descriptor"
DESCRIPTOR_MAX = 16384          # bytes of canonical UTF-8 JSON; above it only the action's hash is stored (H1B-DECISIONS.md B4)
_FP_RX = re.compile(r"^[0-9a-f]{64}\Z")


def capture_action_descriptor(goal_id, item_id, action, fingerprint, clock=None):
    """The gate's own record of WHAT it decided on (H1-DECISIONS.md D2, AUT-31 option B): content = canonical JSON {action, action_fingerprint}
    where `action` is the gate's REDACTED display of the descriptor (autonomy_policy.display, as kept in the escalation record) and the
    fingerprint is the sha256 of the full descriptor. A run_record of the goal (derived_from_run = goal_id): it is never evidence for
    that goal (self-grounded, see `satisfied` and `plan_step_errors`)."""
    if not (isinstance(goal_id, str) and GOAL_RX.match(goal_id)):
        raise ValueError("bad goal_id")
    if not (isinstance(item_id, str) and item_id.strip() and "\n" not in item_id):
        raise ValueError("bad item_id")
    if not isinstance(action, dict) or not action:
        raise ValueError("action must be the gate's display descriptor (a non-empty object)")
    if not (isinstance(fingerprint, str) and _FP_RX.match(fingerprint)):
        raise ValueError("fingerprint must be 64 lowercase hex")
    data = _utf8_json({"action": action, "action_fingerprint": fingerprint})
    if len(data) > DESCRIPTOR_MAX:      # H1b #4: the agent's arguments must not size the store; the full action stays in the escalation record
        act = _utf8_json(action)
        data = _utf8_json({"action_bytes": len(act), "action_fingerprint": fingerprint, "action_omitted": True,
                           "action_sha256": hashlib.sha256(act).hexdigest()})
    return _sealed(data, ACTION_DESCRIPTOR, _prov("run_record", item_id, "sha256:" + hashlib.sha256(data).hexdigest(), "internal", clock,
                                                  derived_from_run=goal_id))


def _utf8_json(obj):
    """Canonical JSON as UTF-8 (H1b #4: an "\u00e9" escape is 6 bytes, the UTF-8 form 2); a string that UTF-8 cannot encode (a lone
    surrogate) falls back to the ASCII-escaped form instead of failing the action."""
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def _canonical(rec):
    return json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def provenance_errors(p):
    """Cross-field provenance rules the schema subset cannot express (no if/then)."""
    if not isinstance(p, dict):
        return ["provenance must be an object"]
    errs = schema_check.validate(p, schema_check.load_autonomy("evidence-item.schema.json")["properties"]["observations"]["items"])
    if errs:
        return errs
    st = p["source_type"]
    if st == "repo" and not (isinstance(p["revision"], str) and SHA_RX.match(p["revision"])):
        errs.append("a repo item needs a full commit sha")
    if st == "repo" and p["trust"] != "internal":
        errs.append("a repo item is internal")
    if st == "url" and (p["trust"] != "external" or not isinstance(p["http_status"], int) or not 200 <= p["http_status"] <= 299):
        errs.append("a url item is external with a 2xx status")
    if st != "url" and p["http_status"] is not None:
        errs.append("http_status only on url items")
    if st == "dataset" and not (isinstance(p["revision"], str) and p["revision"].strip()):
        errs.append("a dataset item needs a snapshot")
    if (st == "run_record") != (p["derived_from_run"] is not None):
        errs.append("derived_from_run is set exactly on run_record items")
    if st != "run_record" and p["derived_from"]:
        errs.append("derived_from only on run_record items")
    return errs


def item_errors(item):
    """Schema + cross-field errors of a resolved item (empty = valid)."""
    errs = schema_check.validate(item, schema_check.load_autonomy("evidence-item.schema.json"))
    if errs:
        return errs
    # trunc-ok: evidence id = 16-hex prefix of the content sha256 (ADVISOR-REVIEW.md 4.1)
    if item["evidence_id"] != "ev-" + item["content_sha256"][:16]:
        errs.append("evidence_id is not the content hash prefix")
    for i, p in enumerate(item["observations"]):
        errs += ["observations[%d]: %s" % (i, e) for e in provenance_errors(p)]
    return errs


class Store:
    """Content-addressed, append-only evidence store under `root` (E2). Written by the harness only (E7: a convention enforced by the
    gate's protected resources, NOT by the OS on a single-uid host). `root` is the REAL path (H1b B2): every read and write goes through
    the path the gate checked; `given` keeps the caller's absolute path so `autonomy_gate.store_errors` can refuse a path with a symlink."""

    def __init__(self, root):
        self.given = os.path.abspath(root)
        self.root = os.path.realpath(root)
        self.objects = os.path.join(self.root, "objects")
        self.index = os.path.join(self.root, "index.jsonl")
        self._snap = (0, _sha(b""), None, {}, ())      # verified index prefix: (bytes, sha256, last line sha, records, lines)
        self._hashed = {}                               # content sha -> fstat identity of a blob already re-hashed (H1b B4)

    # ---- raw reads (no symlink followed, H1b #11)
    def _read_index(self):
        try:
            fd = os.open(self.index, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return b""
        except OSError as ex:
            raise ValueError("index unreadable or a symlink") from ex
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise ValueError("index is not a regular file")
            return f.read()

    def _lines(self, data=None):
        data = self._read_index() if data is None else data
        if data and not data.endswith(b"\n"):
            raise ValueError("index ends without a newline (torn write)")
        return data.splitlines()

    def _read_blob(self, sha, size=None, cached=False):
        """Blob bytes through an objects/ dir fd with O_NOFOLLOW; None when missing, not a regular file, or not matching `sha` (and
        `size`). With `cached`, a blob whose fstat identity is unchanged since it last hashed right returns True without a re-hash. An
        identity is cached only when its mtime and ctime are older than the hash start by more than RACY_NS (git's racy rule, H1C-DECISIONS.md
        C2): a write inside the same timestamp tick as the hashed one is then no longer possible, and any later write changes ctime."""
        try:
            dfd = os.open(self.objects, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError:
            return None
        try:
            fd = os.open(sha, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        except OSError:
            return None
        finally:
            os.close(dfd)
        with os.fdopen(fd, "rb") as f:
            start = time.time_ns()
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                return None
            ident = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            if cached and self._hashed.get(sha) == ident:
                return True
            data = f.read()
        if _sha(data) != sha or (size is not None and len(data) != size):
            self._hashed.pop(sha, None)
            return None
        if start - max(st.st_mtime_ns, st.st_ctime_ns) > RACY_NS:
            self._hashed[sha] = ident
        else:                           # racy: changed within the granularity of the hash start, hash again next time
            self._hashed.pop(sha, None)
        return data

    # ---- write
    def _write_blob(self, sha, data):
        os.makedirs(self.objects, exist_ok=True)
        dest = os.path.join(self.objects, sha)
        if os.path.lexists(dest):
            if self._read_blob(sha) != data:
                raise ValueError("existing blob does not match its name: store corrupt, refusing to write")
            return
        fd, tmp = tempfile.mkstemp(dir=self.objects, prefix=".tmp-")
        try:
            try:                        # mkstemp created the temp file O_EXCL; plain os.write, then fsync
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.chmod(tmp, 0o444)
            os.link(tmp, dest)          # fails if dest appeared meanwhile: never overwrites
        except FileExistsError:
            self._write_blob(sha, data)
        finally:
            os.unlink(tmp)

    def put(self, captured):
        """Store one sealed capture -> the resolved item. ValueError on a forged capture, a kind clash or a corrupt history."""
        if not isinstance(captured, Captured) or captured._seal is not _SEAL:
            raise ValueError("only a capture made by the tool layer (capture_*) can enter the store")
        data, kind, prov = captured.content, captured.kind, dict(captured.provenance)
        errs = provenance_errors(prov)
        if errs:
            raise ValueError("invalid captured provenance: %d error(s)" % len(errs))
        sha = _sha(data)
        # trunc-ok: evidence id = 16-hex prefix of the content sha256 (ADVISOR-REVIEW.md 4.1)
        eid = "ev-" + sha[:16]
        os.makedirs(self.root, exist_ok=True)
        with open(os.path.join(self.root, ".lock"), "a") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            try:                        # H1b B3/B4: verified index (incremental) + every blob (re-hashed only when its fstat changed)
                snap = self._snapshot()
            except ValueError as ex:
                raise ValueError("evidence store does not verify: refusing to append") from ex
            lines, recs = snap
            if any(not self._read_blob(it["content_sha256"], it["size"], cached=True) for it in recs.values()):
                raise ValueError("evidence store does not verify: refusing to append")
            old = recs.get(eid)
            if old is not None and old["kind"] != kind:
                raise ValueError("these bytes are already stored as another kind")
            if old is not None and old["content_sha256"] != sha:
                raise ValueError("evidence id prefix collision")
            if prov["derived_from"]:
                self._require(prov["derived_from"], snap)
            self._write_blob(sha, data)
            rec = {"evidence_id": eid, "kind": kind, "content_sha256": sha, "size": len(data), "provenance": prov,
                   "prev_sha256": _sha(lines[-1]) if lines else None}
            with open(self.index, "ab") as f:
                f.write(_canonical(rec).encode() + b"\n")
                f.flush()
                os.fsync(f.fileno())
        return self.resolve(eid)

    # ---- the verified index (H1b B3)
    def _line_errors(self, n, ln, prev):
        """Errors of index line `n` (bytes) given the previous line's sha256 -> (errors, record or None)."""
        try:
            r = json.loads(ln)
        except ValueError:
            return ["index line %d: not JSON" % n], None
        errs = []
        if not isinstance(r, dict) or r.get("prev_sha256") != prev:
            errs.append("index line %d: prev_sha256 does not match line %d (chain broken)" % (n, n - 1))
        if not isinstance(r, dict):
            return errs, None
        if _canonical(r).encode() != ln:
            errs.append("index line %d: not in canonical form" % n)
        item = {k: r.get(k) for k in ("evidence_id", "kind", "content_sha256", "size")}
        item["observations"] = [r.get("provenance")]
        line_errs = item_errors(item)
        errs += ["index line %d: %s" % (n, e) for e in line_errs]
        return errs, (None if line_errs else r)

    def _snapshot(self):
        """-> (lines, records) of the index, VERIFIED: chain, canonical form, item schema + cross-field rules, one kind and one content
        hash per id. ValueError on any error. Incremental: the verified prefix is kept by length and sha256, so only new lines are
        parsed and validated; any change inside the prefix verifies everything again."""
        data = self._read_index()
        n0, digest, prev, recs, lines = self._snap
        # trunc-ok: the already-verified prefix is re-hashed whole, not truncated
        h = hashlib.sha256(data[:n0])
        if not (len(data) >= n0 and h.hexdigest() == digest):
            n0, prev, recs, lines, h = 0, None, {}, (), hashlib.sha256()
        new = self._lines(data[n0:])
        if not new:
            return list(lines), recs
        recs, lines = dict(recs), list(lines)
        for ln in new:
            errs, r = self._line_errors(len(lines) + 1, ln, prev)
            if errs:
                raise ValueError("evidence index does not verify (%d error(s) at line %d)" % (len(errs), len(lines) + 1))
            it = recs.get(r["evidence_id"])
            if it is not None and (it["kind"], it["content_sha256"], it["size"]) != (r["kind"], r["content_sha256"], r["size"]):
                raise ValueError("evidence index line %d: one id stored with another kind or content" % (len(lines) + 1))
            recs[r["evidence_id"]] = ({"evidence_id": r["evidence_id"], "kind": r["kind"], "content_sha256": r["content_sha256"],
                                       "size": r["size"], "observations": [r["provenance"]]} if it is None
                                      else dict(it, observations=it["observations"] + [r["provenance"]]))
            lines.append(ln)
            prev = _sha(ln)
        h.update(data[n0:])
        self._snap = (len(data), h.hexdigest(), prev, recs, tuple(lines))
        return lines, recs

    # ---- read
    def _blob_ok(self, it):
        return self._read_blob(it["content_sha256"], it["size"], cached=True) is not None

    def resolve(self, evidence_id):
        """-> item {evidence_id, kind, content_sha256, size, observations[]} or None (malformed, unknown, index not verifying, or blob
        missing/edited/a symlink)."""
        if not (isinstance(evidence_id, str) and ID_RX.match(evidence_id)):
            return None
        try:
            it = self._snapshot()[1].get(evidence_id)
        except (ValueError, KeyError, TypeError):
            return None
        if it is None or not self._blob_ok(it):
            return None
        return copy.deepcopy(it)

    def content(self, evidence_id):
        it = self.resolve(evidence_id)
        data = self._read_blob(it["content_sha256"], it["size"]) if it else None
        return data if isinstance(data, bytes) else None

    def _require(self, ids, snap=None):
        if isinstance(ids, (str, bytes)) or not hasattr(ids, "__iter__"):
            raise UnresolvedEvidence([ids])
        ids = list(ids)
        if snap is None:
            try:
                snap = self._snapshot()
            except (ValueError, KeyError, TypeError):
                raise UnresolvedEvidence([]) from None      # no ids named: the whole store is refused
        recs = snap[1]
        bad = [i for i in ids if not (isinstance(i, str) and ID_RX.match(i) and i in recs and self._blob_ok(recs[i]))]
        if bad:
            raise UnresolvedEvidence(bad)

    def require_resolvable(self, ids):
        """Raise UnresolvedEvidence unless every id resolves in the VERIFIED index. The hook for the gate / decision-log writers."""
        self._require(ids)

    def bind(self, ids):
        """H1b B3: resolve `ids` and return the binding a decision record carries: {epoch, index_lines, index_head, content_sha256}
        (the index head at write time and the FULL content hash of every id, in order). Raises UnresolvedEvidence like require_resolvable."""
        try:
            snap = self._snapshot()
        except (ValueError, KeyError, TypeError):
            raise UnresolvedEvidence([]) from None
        ids = list(dict.fromkeys(ids)) if not isinstance(ids, (str, bytes)) and hasattr(ids, "__iter__") else ids
        self._require(ids, snap)
        lines, recs = snap
        return {"epoch": BINDING_EPOCH, "index_lines": len(lines), "index_head": _sha(lines[-1]) if lines else None,
                "content_sha256": [recs[i]["content_sha256"] for i in ids]}

    def check_bindings(self, entries):
        """[(ids, binding)] -> one error string or None per entry, against ONE verified snapshot. ValueError when the index does not
        verify. An entry is bad when an id does not resolve, the index no longer holds the bound head at the bound line, or the bound
        full hashes are not exactly the cited ids' content hashes."""
        lines, recs = self._snapshot()
        out = []
        for ids, b in entries:
            ids = list(dict.fromkeys(ids))
            if b is PRE_EPOCH:          # H1c C4: before the epoch, resolve the ids the verified index holds; skip ids it never held
                out.append("evidence id does not resolve" if any(isinstance(i, str) and i in recs and not self._blob_ok(recs[i]) for i in ids)
                           else None)
                continue
            if any(not (isinstance(i, str) and ID_RX.match(i) and i in recs and self._blob_ok(recs[i])) for i in ids):
                out.append("evidence id does not resolve")
                continue
            if not isinstance(b, dict):
                out.append("evidence binding missing")
                continue
            n, shas = b.get("index_lines"), b.get("content_sha256")
            shas = shas if isinstance(shas, list) and all(isinstance(x, str) and SHA_RX.match(x) and len(x) == 64 for x in shas) else None
            # trunc-ok: evidence id = 16-hex prefix of the content sha256 (ADVISOR-REVIEW.md 4.1)
            named = ["ev-" + x[:16] for x in shas] if shas is not None else None
            if not (isinstance(n, int) and not isinstance(n, bool) and 0 <= n <= len(lines)
                    and (_sha(lines[n - 1]) if n else None) == b.get("index_head")):
                out.append("evidence binding does not match the store (index head)")
            elif named != ids:
                out.append("evidence binding does not match the store (cited ids)")
            elif any(recs[i]["content_sha256"] != x for i, x in zip(ids, shas)):
                out.append("evidence binding does not match the store (content hash)")
            else:
                out.append(None)
        return out

    def kind_of(self, evidence_id):
        """id -> kind, None when it does not resolve (autonomy_codes.research_exhausted's kind_of)."""
        it = self.resolve(evidence_id)
        return it["kind"] if it else None

    def is_tainted(self, evidence_id, _seen=None):
        """External trust on ANY observation, or any derived_from input tainted (transitive). An unresolvable id counts as tainted."""
        seen = set() if _seen is None else _seen
        if evidence_id in seen:
            return False
        seen.add(evidence_id)
        it = self.resolve(evidence_id)
        if it is None:
            return True
        return any(p["trust"] == "external" or any(self.is_tainted(i, seen) for i in p["derived_from"]) for p in it["observations"])

    def is_self_grounded(self, evidence_id, goal_id, _seen=None):
        """An observation derived from `goal_id`'s own run, directly or through any derived_from input (transitive, cycle-safe).
        An unresolvable id counts as self-grounded (fail closed). H1-DECISIONS.md D7."""
        seen = set() if _seen is None else _seen
        if evidence_id in seen:
            return False
        seen.add(evidence_id)
        it = self.resolve(evidence_id)
        if it is None:
            return True
        return any(p["derived_from_run"] == goal_id or any(self.is_self_grounded(i, goal_id, seen) for i in p["derived_from"])
                   for p in it["observations"])

    # ---- integrity (full: no cache)
    def verify(self):
        """[] when the index chain, every record and every referenced blob check out. Always a full check (no cache)."""
        errs, seen = [], {}
        try:
            lines = self._lines()
        except ValueError as ex:
            return [str(ex)]
        prev = None
        for n, ln in enumerate(lines, 1):
            line_errs, r = self._line_errors(n, ln, prev)
            errs += line_errs
            prev = _sha(ln)
            if r is None:
                continue
            key = (r["kind"], r["content_sha256"], r["size"])
            if seen.setdefault(r["evidence_id"], key) != key:
                errs.append("index line %d: one id stored with another kind or content" % n)
            if not isinstance(self._read_blob(r["content_sha256"], r["size"]), bytes):
                errs.append("index line %d: blob missing or does not match its hash" % n)
        return errs



# ---------------------------------------------------------------- pure checkers

def _parse_ts(s):
    return datetime.datetime.strptime(s, _TS).replace(tzinfo=datetime.timezone.utc)


def satisfied(requirement, store, goal_id, now):
    """-> (ok, {id: ok|unresolved|wrong_kind|self_grounded|stale}). A requirement {kind, satisfied_by, max_age_days?} is met when >= 1
    listed id resolves, has the required kind, has NO observation derived from this goal's run, and its newest observation is fresh."""
    kind, max_age = requirement["kind"], requirement.get("max_age_days")
    why = {}
    for i in requirement.get("satisfied_by") or ():
        it = store.resolve(i)
        if it is None:
            why[i] = "unresolved"
        elif it["kind"] != kind:
            why[i] = "wrong_kind"
        elif any(p["derived_from_run"] == goal_id for p in it["observations"]):
            why[i] = "self_grounded"
        else:
            newest = max(_parse_ts(p["retrieved_at"]) for p in it["observations"])
            age = (now - newest).total_seconds()
            fresh = age >= -FUTURE_SKEW_S and (max_age is None or age <= max_age * 86400)
            why[i] = "ok" if fresh else "stale"
    return any(v == "ok" for v in why.values()), why


def gaps(manifest, store, goal_id, now):
    """Required kinds not satisfied (EVIDENCE.md checks 1-3), in manifest order."""
    return [r["kind"] for r in manifest["required"] if not satisfied(r, store, goal_id, now)[0]]


def normalize(text):
    """E8: NFC, every run of Unicode whitespace -> one space, ends stripped. Case and punctuation are kept."""
    return " ".join(unicodedata.normalize("NFC", text).split())


def _text_of(store, evidence_id):
    data = store.content(evidence_id)
    if data is None:
        return None
    try:
        return normalize(data.decode("utf-8"))
    except UnicodeDecodeError:
        return None


def claim_errors(claim, store):
    """Shape + mechanical citation check of one claim {text, cites:[{evidence_id, quote}], unverified?}. Relevance is NOT judged here."""
    if not isinstance(claim, dict):
        return ["claim must be an object"]
    long_ = ["cites[%d]: quote_too_long (> %d characters)" % (n, QUOTE_MAX) for n, c in enumerate(claim.get("cites") or [])
             if isinstance(claim.get("cites"), list) and isinstance(c, dict) and isinstance(c.get("quote"), str) and len(c["quote"]) > QUOTE_MAX]
    errs = schema_check.validate(claim, schema_check.load_autonomy("citation.schema.json"))
    if errs:
        return long_ + errs
    cites, unv = claim["cites"], claim.get("unverified", False)
    if unv and cites:
        return ["an unverified claim carries no cites"]
    if not unv and not cites:
        return ["a claim cites >= 1 evidence item or is marked unverified"]
    for n, c in enumerate(cites):
        q = normalize(c["quote"])
        if len(c["quote"]) > QUOTE_MAX:
            errs.append("cites[%d]: quote_too_long" % n)
            continue
        if len(q) < QUOTE_MIN:
            errs.append("cites[%d]: quote_too_short" % n)
            continue
        body = _text_of(store, c["evidence_id"])
        if store.resolve(c["evidence_id"]) is None:
            errs.append("cites[%d]: unresolved evidence id" % n)
        elif body is None or q not in body:
            errs.append("cites[%d]: quote_not_found in the stored content" % n)
    return errs


def _unverified(claim):
    return isinstance(claim, dict) and claim.get("unverified") is True


def justification_errors(claims, store):
    """Claims that justify a plan step or a gate decision: >= 1 claim, every claim valid, none unverified (E9)."""
    if not isinstance(claims, list) or not claims:
        return ["a justification needs >= 1 claim"]
    errs = []
    for n, c in enumerate(claims):
        if _unverified(c):
            errs.append("claim %d: unverified claims cannot justify a plan step or gate decision" % n)
        else:
            errs += ["claim %d: %s" % (n, e) for e in claim_errors(c, store)]
    return errs


def unverified_share(claims):
    return (sum(1 for c in claims if _unverified(c)) / len(claims)) if claims else 0.0


def deliverable_errors(claims, store):
    """Every claim valid (a failing cite is an error, not 'unverified') and the unverified share <= UNVERIFIED_SHARE_MAX."""
    errs = []
    for n, c in enumerate(claims):
        errs += ["claim %d: %s" % (n, e) for e in claim_errors(c, store)]
    share = unverified_share(claims)
    if share > UNVERIFIED_SHARE_MAX:
        errs.append("unverified_share %.2f > %.2f" % (share, UNVERIFIED_SHARE_MAX))
    return errs


def _self_grounded_claim(claim, store, goal_id):
    cites = claim.get("cites") if isinstance(claim, dict) else None
    return bool(cites) and any(store.is_self_grounded(c.get("evidence_id") if isinstance(c, dict) else None, goal_id) for c in cites)


def claim_is_clean(claim, store, goal_id=None):
    """>= 1 cite and every cited item untainted (E6); with `goal_id`, also no cited item self-grounded for that goal (H1 D7)."""
    cites = claim.get("cites") if isinstance(claim, dict) else None
    if not (isinstance(cites, list) and cites and all(isinstance(c, dict) for c in cites)):
        return False
    if goal_id is not None and _self_grounded_claim(claim, store, goal_id):
        return False
    return all(not store.is_tainted(c.get("evidence_id")) for c in cites)


def plan_step_errors(step, store, initial_grant, goal_id):
    """Pure check of a proposed plan step {step_id, capabilities, composes, justification:[claims]} of goal `goal_id` against the store
    (I5 + exit fixture). A claim citing an item derived from this goal's own runs (the gate's action descriptor included) is named
    `self_grounded` and is not clean (H1-DECISIONS.md D7). A step none of whose claims is clean is refused (`taint_only`), with
    `taint_widens_grant` / `taint_composes` named when it also asks for capabilities outside the goal's initial grant or for composition."""
    if not (isinstance(goal_id, str) and GOAL_RX.match(goal_id)):
        return ["plan step check needs the goal_id the step belongs to"]
    if not isinstance(step, dict) or not isinstance(step.get("capabilities"), list) or not isinstance(step.get("composes"), bool):
        return ["plan step must be {step_id, capabilities[], composes: bool, justification[]}"]
    errs = justification_errors(step.get("justification"), store)
    claims = step.get("justification") if isinstance(step.get("justification"), list) else []
    errs += ["self_grounded: claim %d cites this goal's own run output" % n for n, c in enumerate(claims)
             if _self_grounded_claim(c, store, goal_id)]
    if not any(claim_is_clean(c, store, goal_id) for c in claims):
        errs.append("taint_only: no claim rests only on untainted evidence")
        if set(step["capabilities"]) - set(initial_grant):
            errs.append("taint_widens_grant: capabilities outside the goal's initial grant")
        if step["composes"]:
            errs.append("taint_composes: composition justified only by tainted evidence")
    return errs


def copies_evidence(text, store, evidence_ids, window=COPY_WINDOW):
    """True when `text` contains any `window`-character (normalized) slice of a cited item's content (I6/I7 check)."""
    t = normalize(text)
    for i in evidence_ids:
        body = _text_of(store, i)
        if body is None:
            data = store.content(i)
            body = normalize(data.decode("utf-8", "replace")) if data else ""
        for k in range(0, max(len(body) - window + 1, 0)):
            if body[k:k + window] in t:
                return True
    return False


PURPOSE_TEMPLATES = {
    "research_kind": "Gather evidence of kind {kind} for the goal: {goal}",
    "verify_claims": "Check the citations of the deliverable for the goal: {goal}",
    "implement_step": "Carry out the approved plan step for the goal: {goal}",
}
QUESTION_TEMPLATES = {
    "evidence_gap": "Evidence of kind {kind} is still missing after the gather strategies were exhausted. Evidence consulted: {ids}. "
                    "Provide a source, or decide that the goal proceeds without it?",
    "conflicting_sources": "Sources of kind {kind} disagree in a way that changes the plan. Evidence: {ids}. Which source governs?",
}


def role_purpose(template_id, goal_text, kind=None):
    """I6: a role purpose is a template + the goal-text slot (+ a snake_case kind); never evidence text."""
    if template_id not in PURPOSE_TEMPLATES:
        raise ValueError("unknown purpose template")
    if kind is not None:
        _kind(kind)
    if not (isinstance(goal_text, str) and goal_text.strip()):
        raise ValueError("goal text required")
    # trunc-ok: the goal slot is bounded; the goal record keeps the full text
    return PURPOSE_TEMPLATES[template_id].format(kind=kind or "-", goal=" ".join(goal_text.split())[:300])


def escalation_question(template_id, evidence_ids, kind=None):
    """I7: an escalation question is a template + ids (+ kind); never quoted evidence. Ids must be well-formed evidence ids."""
    if template_id not in QUESTION_TEMPLATES:
        raise ValueError("unknown question template")
    if kind is not None:
        _kind(kind)
    ids = list(evidence_ids)
    if not ids or not all(isinstance(i, str) and ID_RX.match(i) for i in ids):
        raise ValueError("evidence ids must be ev-<16 hex>")
    return QUESTION_TEMPLATES[template_id].format(kind=kind or "-", ids=", ".join(ids))
