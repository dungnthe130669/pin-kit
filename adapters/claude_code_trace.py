"""Neutral trace from a Claude Code transcript jsonl. Stores NO message text and NO tool arguments:
only tool names, sizes, sha8 of canonical args (loop detection), flags, timestamps, model, token usage.
Assistant lines repeat per content block with the same message id: usage is counted once per id."""
import datetime, hashlib, json

LOOP_MIN = 3  # >= this many consecutive identical (tool, args) calls = a loop
TOKEN_KEYS = (("input", "input_tokens"), ("cache_creation", "cache_creation_input_tokens"),
              ("cache_read", "cache_read_input_tokens"), ("output", "output_tokens"))


def _bucket(v):
    """A reported token bucket: a finite non-negative whole number (not bool). Anything else is NOT a report."""
    from core import safety
    return safety.bucket(v)


def _usage(u):
    """None (unknown) unless at least one recognized bucket carries a valid number; unreported buckets inside a reported turn are 0."""
    if not isinstance(u, dict):
        return None
    vals = {k: _bucket(u.get(src)) for k, src in TOKEN_KEYS}
    if all(v is None for v in vals.values()):
        return None
    return {k: v or 0 for k, v in vals.items()}


def _ts(s):
    try:
        return datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except Exception:
        return None


def _sha8(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:8]


def _size(v):
    return len(v) if isinstance(v, str) else len(json.dumps(v, default=str))


def _name(v):
    """Untrusted identifier -> str or None (a number/list/dict model, tool name or id never becomes a key or a startswith receiver)."""
    return v if isinstance(v, str) else None


def parse(path):
    ev, calls = [], {}   # calls: tool_use_id -> event
    seen_msgs = set()
    times, failed = [], set()
    run_sig, run_len, runs = None, 0, []
    with open(path, errors="replace") as fh:
        for line in fh:
            try:
                d = json.loads(line)
            except Exception:
                continue
            if not isinstance(d, dict):
                continue
            t = _ts(d.get("timestamp") or "")
            m = d.get("message")
            if not isinstance(m, dict):
                continue
            if t is not None:
                times.append(t)
            content = m.get("content")
            if d.get("type") == "assistant" and ("model" in m or isinstance(m.get("usage"), dict)):   # F04: a usage-bearing turn without a model is KEPT (model null), never dropped
                mid = _name(m.get("id")) or "anon-%d" % len(ev)
                if mid not in seen_msgs:
                    seen_msgs.add(mid)
                    u = m.get("usage") if isinstance(m.get("usage"), dict) else {}
                    # no usage object on the line = usage UNKNOWN for this turn (null), never zeros
                    ev.append({"i": len(ev), "kind": "turn", "t": t, "model": _name(m.get("model")),
                               "usage": _usage(u)})
                for b in content if isinstance(content, list) else []:
                    if isinstance(b, dict) and b.get("type") == "tool_use":
                        sha = _sha8([b.get("name"), b.get("input")])
                        e = {"i": len(ev), "kind": "tool_call", "t": t, "tool": _name(b.get("name")), "args_sha8": sha,
                             "args_size": _size(b.get("input")), "retry": sha in failed}
                        ev.append(e)
                        if _name(b.get("id")) is not None:
                            calls[b.get("id")] = e
                        if sha == run_sig:
                            run_len += 1
                        else:
                            if run_len >= LOOP_MIN:
                                runs.append(run_len)
                            run_sig, run_len = sha, 1
            elif d.get("type") == "user":
                for b in content if isinstance(content, list) else []:
                    if isinstance(b, dict) and b.get("type") == "tool_result":
                        c = calls.get(b.get("tool_use_id")) if _name(b.get("tool_use_id")) is not None else None
                        ok = not bool(b.get("is_error"))
                        ev.append({"i": len(ev), "kind": "tool_result", "t": t, "tool": c and c["tool"], "ok": ok,
                                   "result_size": _size(b.get("content")) if b.get("content") is not None else None,
                                   "duration_s": (t - c["t"]) if (c and c["t"] is not None and t is not None) else None})
                        if c:
                            (failed.discard if ok else failed.add)(c["args_sha8"])
    if run_len >= LOOP_MIN:
        runs.append(run_len)
    return ev, times, runs


def trace(path):
    ev, times, runs = parse(path)
    turns = [e for e in ev if e["kind"] == "turn"]
    calls = [e for e in ev if e["kind"] == "tool_call"]
    results = [e for e in ev if e["kind"] == "tool_result"]
    hist = {}
    for c in calls:
        hist[c["tool"]] = hist.get(c["tool"], 0) + 1
    errs = sum(1 for r in results if r["ok"] is False)
    reported = [t for t in turns if t.get("usage")]
    tok = {k: sum(t["usage"][k] for t in reported) for k, _ in TOKEN_KEYS} if reported else None
    tt = sorted(times)
    stall = max((b - a for a, b in zip(tt, tt[1:])), default=None)
    return {"schema_version": 3, "source": "claude-code", "events": ev, "summary": {
        "usage_known": bool(reported), "usage_complete": bool(turns) and len(reported) == len(turns), "turns_with_usage": len(reported),
        "n_turns": len(turns), "n_tool_calls": len(calls), "n_errors": errs,
        "n_retries": sum(1 for c in calls if c["retry"]),
        "error_rate": (errs / len(results)) if results else None, "tool_histogram": hist, "tokens": tok,
        "models": sorted({t["model"] for t in turns if t["model"] and not t["model"].startswith("<")}),
        "loops": {"count": len(runs), "max_run": max(runs, default=0)},
        "longest_stall_s": stall, "wall_s": (tt[-1] - tt[0]) if len(tt) > 1 else None}}
