#!/usr/bin/env python3
"""Fake `claude` for tests/test_gated_launch.py: no model, no network. Reads scenario.json next to the copy that runs,
records argv, the environment and every stdin message to log.json there, answers the start-up control requests and, on a
user message, emits system/init, optionally runs the configured PreToolUse hook once (as the harness would) and a result."""
import json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sc = json.load(open(os.path.join(HERE, "scenario.json")))
log = {"argv": sys.argv[1:], "env": dict(os.environ), "cwd": os.getcwd(), "stdin": [], "hook": None}


def save():
    tmp = os.path.join(HERE, "log.json.tmp")
    with open(tmp, "w") as fh:
        json.dump(log, fh)
    os.replace(tmp, os.path.join(HERE, "log.json"))


def emit(o):
    sys.stdout.write(json.dumps(o) + "\n")
    sys.stdout.flush()


def flag_settings():
    a = sys.argv
    return json.load(open(a[a.index("--settings") + 1])) if "--settings" in a else None


save()
for ln in sc.get("pre_lines", []):
    emit(ln)
plugins = sc.get("plugins", [{"name": "cc-plugin-x", "path": "builtin", "source": "cc-plugin-x@builtin"}])
for raw in sys.stdin:
    m = json.loads(raw)
    log["stdin"].append(m)
    save()
    if m.get("type") == "control_request":
        sub = m["request"]["subtype"]
        if sub in sc.get("control_fail", []):
            emit({"type": "control_response", "response": {"subtype": "error", "request_id": m["request_id"], "error": "x"}})
            continue
        if sub in sc.get("control_silent", []):
            continue
        if sub == "initialize":
            r = {"claude_code_version": sc.get("version", "2.1.358")}
        elif sub == "reload_plugins":
            r = {"plugins": sc.get("plugins_raw", plugins), "error_count": sc.get("error_count", 0),
                 "mcpServers": sc.get("mcpServers", [])}
            for k in sc.get("omit_reload", []):
                r.pop(k, None)
        else:
            fs = flag_settings()
            srcs = ([{"source": "flagSettings", "settings": fs}] if fs is not None and not sc.get("drop_flag") else [])
            srcs += sc.get("extra_sources", [])
            eff = dict(fs or {})
            eff.update(sc.get("effective_extra", {}))
            r = {"effective": eff, "sources": srcs}
        if sub in sc.get("raw_body", {}):
            r = sc["raw_body"][sub]
        emit({"type": "control_response", "response": {"subtype": "success", "request_id": m["request_id"], "response": r}})
    elif m.get("type") == "user":
        if sc.get("exit_on_user"):
            sys.exit(0)
        if sc.get("turn_before_init"):
            emit({"type": "assistant", "message": {"content": []}})
        init = {"type": "system", "subtype": "init", "claude_code_version": sc.get("version", "2.1.358"),
                "permissionMode": "dontAsk", "plugins": [{"name": p["name"], "path": p["path"]} for p in plugins],
                "mcp_servers": [], "tools": ["Read"]}
        init.update(sc.get("init_override", {}))
        for k in sc.get("init_drop", []):
            init.pop(k, None)
        emit(init)
        if sc.get("hook_event"):
            h = flag_settings()["hooks"]["PreToolUse"][0]["hooks"][0]
            p = subprocess.run([h["command"]] + h["args"], input=json.dumps(sc["hook_event"]).encode(), capture_output=True,
                               timeout=h["timeout"])
            log["hook"] = {"rc": p.returncode, "stdout": p.stdout.decode(), "settings_hook": h}
            save()
        emit({"type": "result", "subtype": "success", "is_error": False, "result": "ok"})
sys.exit(sc.get("exit", 0))
