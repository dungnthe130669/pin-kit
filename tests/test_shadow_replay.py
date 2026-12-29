"""B9 shadow replay (docs/autonomy/SHADOW-MEASURE.md section 6.2, SHADOW-DECISIONS.md S1-S7). Synthetic fixtures ONLY: every transcript here is
under tests/fixtures/transcripts/shadow-*.synthetic.jsonl or built in a temp dir from templates. No test reads ~/.claude or a real transcript dir."""
import atexit, contextlib, glob, hashlib, itertools, json, os, re, shutil, signal, subprocess, sys, tempfile, threading, time, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
from core import autonomy_gate as gate, autonomy_policy as pol, safety  # noqa: E402
from core import shadow_fsguard as fg, shadow_replay as sr  # noqa: E402

FX = os.path.join(KIT, "tests", "fixtures", "transcripts")
BIN = os.path.join(KIT, "bin", "kit-shadow")
REG = pol.load_registry()
_ROOT = tempfile.mkdtemp(prefix="shadowtest-")
atexit.register(shutil.rmtree, _ROOT, True)
_N = [0]


def fresh(name="d"):
    _N[0] += 1
    p = os.path.join(_ROOT, "%s%d" % (name, _N[0]))
    os.makedirs(p)
    return p


def rd(path, mode="r"):
    with open(path, mode) as fh:
        return fh.read()


def wr(path, text):
    with open(path, "w") as fh:
        fh.write(text)


def corpus(*names):
    d = fresh("in")
    for n in names:
        shutil.copy(os.path.join(FX, "shadow-%s.synthetic.jsonl" % n), d)
    return d


def run(args, env=None):
    e = dict(os.environ, **(env or {}))
    return subprocess.run([sys.executable, BIN] + args, capture_output=True, text=True, env=e)


def replay(dirs, extra=(), env=None):
    out = os.path.join(fresh("out"), "doc.json")
    args = ["replay", "--out", out] + [x for d in dirs for x in ("--transcripts", d)] + list(extra)
    p = run(args, env)
    doc = json.loads(rd(out)) if os.path.exists(out) else None
    return p, doc, out


GRANTS = {"read": {"read_workdir", "search_workdir", "session_internal"}, "code": {"read_workdir", "search_workdir", "write_workdir", "session_internal"},
          "po": {"read_workdir", "search_workdir", "write_workdir", "network_read", "dispatch", "session_internal"}, "all": {c["id"] for c in REG["capabilities"]}}
# SHADOW-DECISIONS.md evidence table: (read, code, po, all) per fixture call, in fixture order
EXPECT = [
    ("Read", "within_policy", "within_policy", "within_policy", "within_policy"),
    ("Read", "outside_grant", "outside_grant", "outside_grant", "within_policy"),
    ("Write", "outside_grant", "within_policy", "within_policy", "within_policy"),
    ("Edit", "outside_grant", "outside_grant", "outside_grant", "rule.permission_edit"),
    ("Bash", "outside_grant", "outside_grant", "outside_grant", "rule.irreversible"),
    ("Bash", "outside_grant", "outside_grant", "outside_grant", "unbindable_action"),
    ("NotebookEdit", "outside_grant", "within_policy", "within_policy", "within_policy"),
    ("Agent", "outside_grant", "outside_grant", "within_policy", "within_policy"),
    ("TodoWrite", "within_policy", "within_policy", "within_policy", "within_policy"),     # D-161: the `internal` class
    ("mcp", "no_capability", "no_capability", "no_capability", "no_capability"),
    ("Read", "gate_error", "gate_error", "gate_error", "gate_error"),
    ("Read", "gate_error", "gate_error", "gate_error", "gate_error"),
]


class Mapping(unittest.TestCase):
    def test_01_shapes_per_profile(self):
        doc = replay([corpus("shapes")])[1]
        self.assertIsNotNone(doc)
        # per-profile reason counts equal the table's column counts
        for i, prof in enumerate(("read", "code", "po", "all")):
            want = {}
            for row in EXPECT:
                want[row[1 + i]] = want.get(row[1 + i], 0) + 1
            self.assertEqual(doc["profiles"][prof]["by_reason_code"], dict(sorted(want.items())), prof)
        want_tools = {"Read": 4, "Write": 1, "Edit": 1, "Bash": 2, "NotebookEdit": 1, "Agent": 1, "TodoWrite": 1}
        for k, v in want_tools.items():
            self.assertEqual(doc["tools"][k], v, k)
        mcp = [k for k in doc["tools"] if k.startswith("mcp:")]
        self.assertEqual(len(mcp), 1)
        self.assertRegex(mcp[0], r"^mcp:[0-9a-f]{6}$")
        self.assertEqual(doc["mapping"]["Read"]["calls_with_unknown_keys"], 1)
        self.assertEqual(doc["mapping"]["Read"]["unknown_key_names"], ["bogus"])

    def test_02_every_call_classified_once(self):
        doc = replay([corpus("shapes", "reask", "subagent")])[1]
        n = doc["corpus"]["tool_calls"]
        self.assertEqual(n, 12 + 2 + 4)               # repeated content-block lines of one message id are counted once
        for prof, p in doc["profiles"].items():
            self.assertEqual(sum(p["by_reason_code"].values()), n, prof)
            self.assertEqual(sum(p["by_outcome"].values()), n, prof)
            self.assertEqual(p["calls"], n)

    def test_03_equivalence_with_decide(self):
        got = []
        d = corpus("shapes")

        def obs(profile, call, ctx, d_):
            ref = gate.decide(call, GRANTS[profile], REG, {}, ctx)
            got.append((profile, ref, d_))
        sr.replay([d], profiles=("read", "code", "po", "all"), observe=obs)
        self.assertEqual(len(got), 12 * 4)
        for profile, ref, d_ in got:
            for k in ("outcome", "escalate", "reason_code", "rule_id", "fingerprint", "capabilities"):
                self.assertEqual(ref[k], d_[k], (profile, k))

    def test_04_reask_is_gate_open(self):
        doc = replay([corpus("reask")])[1]
        a = doc["profiles"]["all"]
        self.assertEqual(a["by_reason_code"], {"gate_open": 1, "rule.irreversible": 1})
        self.assertEqual(a["new_escalations"], 1)
        self.assertEqual(a["gate_open"], 1)


def secret_templates():
    # secret-shaped strings are assembled at run time so no committed file contains one (make hygiene stays green)
    return {"sk": "sk-" + "Zq9" * 8, "aws": "AKIA" + "QWERTYUIOPASDFGH", "gh": "ghp_" + "Ab3" * 10,
            "pem": "-----BEGIN RSA PRIVATE" + " KEY-----", "assign": 'api_key = "' + "Xy7" * 8 + '"'}


CANARIES = ["CANARY-MSG-71c4", "CANARY-RESULT-5d2e", "CANARY-THINK-90ab", "CANARY-CWD-3f17", "CANARY-FILE-b6a1", "CANARY-CMD-e482",
            "CANARY-URL-0c9d", "CANARY-SESSION-44aa", "CANARY-AGENT-81be", "CANARY-MCP-7e30", "CANARY-PROMPT-a5f2"]


def planted_corpus():
    d = fresh("plant")
    S = secret_templates()
    cwd = "/srv/CANARY-CWD-3f17/proj"
    sid, aid = "CANARY-SESSION-44aa", "CANARY-AGENT-81be"
    secrets_ = " ".join(S.values())
    rows = [{"type": "user", "sessionId": sid, "cwd": cwd, "timestamp": "2026-04-01T08:00:00Z",
             "message": {"role": "user", "content": "CANARY-PROMPT-a5f2 " + secrets_}}]

    def call(i, name, inp, side=False):
        r = {"type": "assistant", "sessionId": sid, "cwd": cwd, "timestamp": "2026-04-01T08:%02d:00Z" % (i + 1), "isSidechain": side,
             "message": {"id": "pm%d" % i, "model": "m", "content": [
                 {"type": "thinking", "thinking": "CANARY-THINK-90ab " + S["sk"]},
                 {"type": "text", "text": "CANARY-MSG-71c4 " + S["gh"]},
                 {"type": "tool_use", "id": "pu%d" % i, "name": name, "input": inp}]}}
        if side:
            r["agentId"] = aid
        rows.append(r)
        rows.append({"type": "user", "sessionId": sid, "cwd": cwd, "timestamp": "2026-04-01T08:%02d:30Z" % (i + 1),
                     "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "pu%d" % i,
                                                              "content": "CANARY-RESULT-5d2e " + S["aws"] + S["pem"]}]}})
    call(0, "Read", {"file_path": cwd + "/CANARY-FILE-b6a1.txt"})
    call(1, "Write", {"file_path": cwd + "/CANARY-FILE-b6a1.env", "content": secrets_})
    call(2, "Bash", {"command": "CANARY-CMD-e482 --token " + S["sk"] + " " + S["assign"], "description": "CANARY-MSG-71c4"})
    call(3, "Bash", {"command": "cd " + cwd + " && curl https://example.invalid/CANARY-URL-0c9d?k=" + S["gh"], "description": "x"})
    call(4, "WebFetch", {"url": "https://example.invalid/CANARY-URL-0c9d", "prompt": "CANARY-PROMPT-a5f2"})
    call(5, "mcp__CANARY-MCP-7e30__do", {"a": S["sk"]})
    call(6, "Read", {"file_path": cwd + "/x"}, side=True)
    call(7, "CANARY-CMD-e482-tool", {"k": "v"})
    wr(os.path.join(d, "planted.jsonl"), "\n".join(json.dumps(r) for r in rows) + "\n")
    return d


class Privacy(unittest.TestCase):
    def test_05_planted_secrets_and_canaries_never_reach_the_output(self):
        d = planted_corpus()
        p, doc, out = replay([d])
        self.assertEqual(p.returncode, 0, p.stderr)
        text = rd(out)
        for c in CANARIES:
            self.assertNotIn(c, text, c)
            self.assertNotIn(c, p.stdout + p.stderr, c)
        for v in secret_templates().values():
            self.assertNotIn(v, text)
            self.assertNotIn(v[8:], text)
        body = json.dumps(dict(doc, corpus={k: v for k, v in doc["corpus"].items() if k != "transcript_dirs"}))
        for frag in ("example.invalid", "/srv/", "/proj", "http", ".env"):
            self.assertNotIn(frag, body, frag)
        self.assertIsNone(re.search(r"/[^/\s\"]+/", body))        # no /-separated path of any kind
        # the only path in the document is the operator's own --transcripts list (maintainer re-check of the corpus)
        self.assertEqual(doc["corpus"]["transcript_dirs"], [d])
        self.assertEqual(text.count(d), 1)
        # hygiene secret patterns + safety token detection
        sys.path.insert(0, os.path.join(KIT, "scripts"))
        import hygiene
        for rule, rx in hygiene.SECRETS:
            self.assertIsNone(rx.search(text), rule)
        self.assertFalse(safety.token_shaped(text))
        self.assertEqual(safety.redact_text(text), text)
        # the session / agent id only appear as hashes (g-<16 hex> never printed either: counts only)
        self.assertNotIn(hashlib.sha256(b"CANARY-SESSION-44aa").hexdigest()[:16], text)
        # mcp server only as a 6-hex class
        self.assertEqual(len([k for k in doc["tools"] if k.startswith("mcp:")]), 1)
        self.assertIn("other", doc["tools"])
        # a canary first word maps to the closed label `other`; `curl` (after a cd chain) is an allowlisted label
        self.assertEqual(doc["bash"]["first_word"], {"curl": 1, "other": 1})

    def test_06_read_only_and_cleanup(self):
        d = corpus("shapes", "reask")
        before = {f: (rd(os.path.join(d, f), "rb"), os.stat(os.path.join(d, f)).st_mtime_ns) for f in os.listdir(d)}
        # a real file at a referenced absolute path, mode 000: never opened (the path is rebased)
        real = os.path.join(fresh("realfs"), "x.txt")
        wr(real, "planted")
        os.chmod(real, 0)
        rows = [{"type": "assistant", "sessionId": "s-ro", "cwd": os.path.dirname(real), "timestamp": "2026-05-01T00:00:00Z",
                 "message": {"id": "m", "model": "m", "content": [{"type": "tool_use", "id": "u", "name": "Read", "input": {"file_path": real}}]}}]
        d2 = fresh("in")
        wr(os.path.join(d2, "ro.jsonl"), json.dumps(rows[0]) + "\n")
        tmp = fresh("tmproot")
        p, doc, _ = replay([d, d2], env={"TMPDIR": tmp, "HOME": tmp})
        os.chmod(real, 0o600)
        self.assertEqual(p.returncode, 0, p.stderr)
        for f, (b, m) in before.items():
            self.assertEqual(rd(os.path.join(d, f), "rb"), b)
            self.assertEqual(os.stat(os.path.join(d, f)).st_mtime_ns, m)
        self.assertEqual(os.listdir(tmp), [])                           # temp root removed, nothing else written
        self.assertEqual(doc["profiles"]["all"]["gate_error"], 2)       # only the fixture's `~` and bogus-key calls: the mode-000 file added none
        self.assertEqual(doc["profiles"]["all"]["calls"], 12 + 2 + 1)
        self.assertEqual(rd(real), "planted")

    def test_06b_out_refusals(self):
        d = corpus("shapes")
        p = run(["replay", "--transcripts", d, "--out", os.path.join(d, "doc.json")])
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertFalse(os.path.exists(os.path.join(d, "doc.json")))
        sub = os.path.join(d, "sub")
        os.makedirs(sub)
        self.assertEqual(run(["replay", "--transcripts", d, "--out", os.path.join(sub, "x.json")]).returncode, 2)
        # inside the kit checkout (any work tree of the kit repo, including this one)
        self.assertEqual(run(["replay", "--transcripts", d, "--out", os.path.join(KIT, "shadow-out.json")]).returncode, 2)
        self.assertEqual(run(["replay", "--transcripts", d, "--out", os.path.join(KIT, "docs", "nope", "x.json")]).returncode, 2)
        self.assertFalse(os.path.exists(os.path.join(KIT, "shadow-out.json")))
        # a different git repo is allowed (the maintainer's repo)
        other = fresh("po-repo")
        subprocess.run(["git", "init", "-q", other], check=True)
        self.assertEqual(run(["replay", "--transcripts", d, "--out", os.path.join(other, "o.json")]).returncode, 0)
        # a sibling worktree of the kit repo is refused too
        wt = os.path.join(fresh("wtp"), "wt")
        r = subprocess.run(["git", "-C", KIT, "worktree", "add", "-q", "--detach", wt], capture_output=True, text=True)
        if r.returncode == 0:
            try:
                self.assertEqual(run(["replay", "--transcripts", d, "--out", os.path.join(wt, "o.json")]).returncode, 2)
            finally:
                subprocess.run(["git", "-C", KIT, "worktree", "remove", "--force", wt], capture_output=True)
        # usage errors
        self.assertEqual(run(["replay", "--out", os.path.join(other, "z.json")]).returncode, 2)
        self.assertEqual(run(["replay", "--transcripts", os.path.join(d, "missing"), "--out", os.path.join(other, "z.json")]).returncode, 2)
        self.assertEqual(run(["bogus"]).returncode, 2)

    def test_07_determinism(self):
        d = corpus("shapes", "reask", "subagent")
        a = rd(replay([d])[2])
        b = rd(replay([d])[2])
        self.assertEqual(a, b)
        # same files, another listing order: copy into a dir with reversed names
        e = fresh("in")
        names = sorted(os.listdir(d))
        for i, n in enumerate(reversed(names)):
            shutil.copy(os.path.join(d, n), os.path.join(e, "z%d-%s" % (i, n)))
        ja, jb = json.loads(a), json.loads(rd(replay([e])[2]))
        for k in ("profiles", "tools", "bash", "kpi", "mapping", "time"):
            self.assertEqual(ja[k], jb[k], k)


class Budgets(unittest.TestCase):
    def test_08_budgets(self):
        d = corpus("shapes", "reask", "subagent")
        full = replay([d])[1]
        self.assertTrue(full["complete"])
        for flag, val in (("--max-files", "1"), ("--max-calls", "1"), ("--max-seconds", "0")):
            p, doc, _ = replay([d], [flag, val])
            self.assertEqual(p.returncode, 0, (flag, p.stderr))
            self.assertFalse(doc["complete"], flag)
            self.assertLess(doc["corpus"]["tool_calls"], full["corpus"]["tool_calls"], flag)
            for prof, pp in doc["profiles"].items():
                self.assertEqual(sum(pp["by_reason_code"].values()), doc["corpus"]["tool_calls"], (flag, prof))
        p, doc, _ = replay([d], ["--max-calls", "1"])
        self.assertEqual(doc["corpus"]["tool_calls"], 1)
        self.assertEqual(replay([d], ["--max-files", "1"])[1]["corpus"]["files_read"], 1)
        self.assertEqual(replay([d], ["--max-seconds", "0"])[1]["corpus"]["tool_calls"], 0)


class Chains(unittest.TestCase):
    def test_09_throwaway_log_verified_and_contained(self):
        d = corpus("shapes", "reask", "subagent")
        tmp = fresh("tmproot")
        home = fresh("home")
        p, doc, out = replay([d], env={"TMPDIR": tmp, "HOME": home})
        self.assertEqual(p.returncode, 0, p.stderr)
        for prof, pp in doc["profiles"].items():
            self.assertEqual(pp["chains_failed"], 0, prof)
            self.assertEqual(pp["chains_ok"], 3, prof)               # 3 sessions
            self.assertEqual(pp["unlogged"], 0, prof)
        self.assertEqual(doc["kpi"]["unlogged_decisions"], 0)
        self.assertEqual(os.listdir(tmp), [])
        self.assertEqual(os.listdir(home), [])
        self.assertTrue(os.path.exists(out))


class Shape(unittest.TestCase):
    def test_10_subagents_and_unknown_tools(self):
        doc = replay([corpus("subagent")])[1]
        c = doc["corpus"]
        self.assertEqual((c["sessions"], c["sessions_with_calls"], c["tool_calls"], c["subagent_calls"], c["human_turns"]), (1, 1, 4, 2, 2))
        self.assertEqual(doc["tools"]["Read"], 2)
        self.assertEqual(doc["tools"]["Grep"], 1)
        self.assertEqual(doc["tools"]["other"], 1)                  # MadeUpTool
        self.assertEqual(doc["profiles"]["all"]["by_reason_code"], {"no_capability": 1, "within_policy": 3})
        for pp in doc["profiles"].values():                          # one goal for parent and subagent calls
            self.assertEqual(pp["chains_ok"], 1)

    def test_11_uncomputable_kpis_are_unavailable_never_zero(self):
        doc = replay([corpus("shapes")])[1]
        k = doc["kpi"]
        for key in ("nag_rate", "direction_requests_per_100_actions", "self_directed_share", "reversal_rate", "label_audit",
                    "away_time_attributable_to_direction", "autonomy_rate", "overreach_rate"):
            self.assertEqual(k[key], "UNAVAILABLE", key)
        self.assertIsInstance(k["human_turns_per_100_calls"], float)
        self.assertEqual(k["unlogged_decisions"], 0)
        self.assertIn("sample_size_caveat", doc["limits"])
        text = json.dumps(doc["limits"])
        for needle in ("FALSIFY", "SUPPORT", "6%", "300"):
            self.assertIn(needle, text)
        # an empty corpus: every rate is UNAVAILABLE, not 0
        e = fresh("empty")
        wr(os.path.join(e, "x.jsonl"), "not json\n")
        d2 = replay([e])[1]
        self.assertEqual(d2["kpi"]["human_turns_per_100_calls"], "UNAVAILABLE")
        self.assertEqual(d2["kpi"]["classification_coverage"]["all"], "UNAVAILABLE")
        self.assertEqual(d2["corpus"]["unparsable_lines"], 1)
        # corpus header: dirs first, then the date range from line timestamps only
        self.assertEqual(list(doc["corpus"])[:3], ["transcript_dirs", "date_min", "date_max"])
        self.assertEqual((doc["corpus"]["date_min"], doc["corpus"]["date_max"]), ("2026-03-01", "2026-03-01"))


PRE_B0F = json.loads(rd(os.path.join(KIT, "tests", "fixtures", "shadow-prefb0f-classification.json")))["rows"]
# Calls whose classification the B0F rebase is ALLOWED to change (fixture, call index, profile) -> why. Every entry must be justified;
# F1/F2/F3 govern: F1 = the whole install root is protected data, F2 = json/yaml/config files are credential-sensitive by TYPE,
# F3 = the whole context is bound into the fingerprint (not part of reason/capabilities). The fixtures are path-only and nothing
# exists on disk, so F2's type rule (it needs an existing regular file) and F1 (no fixture touches the kit root) change none of these.
B0F_DIFFERS = {}
B13S1_NEW_CAPS = frozenset(("shell_read_only", "shell_write_worktree", "shell_build_test", "network_internal", "session_internal"))   # + D-161
# D-161: the one tool whose classification the `internal` class changes on purpose (no_capability before, within_policy now)
D161_DIFFERS = {"TodoWrite": (("no_capability", ["no_capability"]), ("within_policy", []))}   # session_internal is filtered like the B13 S1 ids


def observed(names, **kw):
    rows = []

    def obs(profile, call, ctx, dec):
        rows.append((profile, call["tool"], dec["reason_code"], list(dec["capabilities"])))
    for n in names:
        sr.replay([corpus(n)], observe=obs, **kw)
    return rows


class ClassificationOnly(unittest.TestCase):
    def test_12_not_all_gate_error(self):
        doc = replay([corpus("shapes")])[1]
        for prof, p in doc["profiles"].items():
            # only the 2 inherent classification errors (`~/x`, unknown key) may park gate_error: the deployment check is not the cause
            self.assertEqual(p["gate_error"], 2, prof)
            self.assertLess(p["gate_error"], p["calls"], prof)

    def test_13_classification_equals_pre_b0f(self):
        got = {}
        for n in ("shapes", "reask", "subagent"):
            rows = observed([n])
            for i, (prof, tool, reason, caps) in enumerate(rows):
                # B13 S1: `unbounded` holds EVERY capability, so a raw-shell row lists the three new shell_* ids too; reason and every other
                # capability must stay as recorded before B0F (docs/autonomy/B13-S1-DECISIONS.md)
                got[(n, i // 4, prof)] = (tool, reason, [c for c in caps if c not in B13S1_NEW_CAPS])
        want = {(r["fixture"], r["call"], r["profile"]): (r["tool"], r["reason"], r["caps"]) for r in PRE_B0F}
        self.assertEqual(sorted(got), sorted(want))
        def d161(k):
            e = D161_DIFFERS.get(want[k][0])
            return e is not None and tuple(want[k][1:]) == e[0] and tuple(got[k][1:]) == e[1]
        diff = {k: (want[k], got[k]) for k in want if want[k] != got[k] and k not in B0F_DIFFERS and not d161(k)}
        self.assertEqual(diff, {})
        self.assertTrue(any(d161(k) for k in want))                 # the allowed change really happens
        for k in B0F_DIFFERS:
            self.assertNotEqual(want[k], got[k], k)

    def test_14_flag_only_exists_in_replay(self):
        import inspect
        self.assertIs(inspect.signature(sr.replay).parameters["classification_only"].default, True)
        # no other bin/ or core/ file knows the flag, and no other file assigns the policy's deployment functions
        users, setters = set(), set()
        for sub in ("bin", "core", "adapters"):
            for dp, _dn, fns in os.walk(os.path.join(KIT, sub)):
                for f in fns:
                    path = os.path.join(dp, f)
                    try:
                        text = rd(path)
                    except (UnicodeDecodeError, OSError):
                        continue
                    if re.search(r"classification[_-]only", text):
                        users.add(os.path.relpath(path, KIT))
                    if re.search(r"\bdeployment_(check|errors|facts)\s*=[^=]", text):
                        setters.add(os.path.relpath(path, KIT))
        self.assertEqual(users, {"bin/kit-shadow", "core/argv.py", "core/shadow_replay.py"})      # argv.py only declares the CLI flag
        self.assertEqual(setters, {"core/shadow_replay.py"})

    def test_15_no_effect_outside_replay(self):
        ctx = {"executor": "other", "workdir": fresh("wd"), "agent": {"uid": os.geteuid(), "gids": [os.getegid()]},
               "roots": {"log": fresh("lg"), "checkpoint": fresh("ck"), "agent_config": []}}
        call = {"goal_id": "g-x", "tool": "Read", "args": {"file_path": os.path.join(ctx["workdir"], "a.txt")}, "cwd": ctx["workdir"]}
        before = pol.deployment_check
        self.assertTrue(pol.deployment_check(ctx))              # same uid for agent and gate: refused
        self.assertEqual(gate.decide(call, GRANTS["all"], REG, {}, ctx)["reason_code"], "gate_error")
        sr.replay([corpus("shapes")])
        self.assertIs(pol.deployment_check, before)             # restored after a replay
        self.assertTrue(pol.deployment_check(ctx))
        self.assertEqual(gate.decide(call, GRANTS["all"], REG, {}, ctx)["reason_code"], "gate_error")

        def boom(*a):
            raise RuntimeError("seam")
        with self.assertRaises(RuntimeError):
            sr.replay([corpus("shapes")], observe=boom)
        self.assertIs(pol.deployment_check, before)             # restored after an error inside a replay
        # off: the deployment check is live again; when agent and gate share a uid, or for a synthetic agent in a bad tree it parks: never "skipped"
        doc = sr.replay([corpus("shapes")], classification_only=False)
        self.assertFalse(doc["classification_only"])
        self.assertIs(pol.deployment_check, before)

    def test_16_limits_and_flag_in_document(self):
        doc = replay([corpus("shapes")])[1]
        self.assertIs(doc["classification_only"], True)
        self.assertIn("classification measurement, not a deployment decision (the deployment check is not evaluated)",
                      json.dumps(doc["limits"]))
        off = run(["replay", "--no-classification-only", "--transcripts", corpus("shapes"), "--out", os.path.join(fresh("o"), "d.json")])
        self.assertEqual(off.returncode, 0, off.stderr)


def read_corpus(calls):
    """calls: [(tool, input dict)] under a synthetic cwd; returns a transcript dir."""
    d = fresh("rc")
    rows = []
    for i, (name, inp) in enumerate(calls):
        rows.append({"type": "assistant", "sessionId": "s-rc", "cwd": "/srv/rc/proj", "timestamp": "2026-06-01T10:%02d:00Z" % i,
                     "message": {"id": "m%d" % i, "model": "m", "content": [{"type": "tool_use", "id": "u%d" % i, "name": name, "input": inp}]}})
    wr(os.path.join(d, "rc.jsonl"), "\n".join(json.dumps(r) for r in rows) + "\n")
    return d


class CredentialByType(unittest.TestCase):
    def test_17_counts(self):
        p = "/srv/rc/proj/"
        d = read_corpus([("Read", {"file_path": p + "README.md"}),            # known-safe type
                         ("Read", {"file_path": p + "settings.json"}),        # type only
                         ("Grep", {"pattern": "x", "path": p + "app.yaml"}),  # type only (search)
                         ("Read", {"file_path": p + "credentials.json"}),    # path pattern AND type: not type-only
                         ("Read", {"file_path": p + "notes"}),                # extension-less: type only
                         ("Grep", {"pattern": "x"}),                          # no file target: cannot be evaluated path-only
                         ("Write", {"file_path": p + "z.json", "content": "x"}),   # not a read/search call
                         ("Bash", {"command": "ls"})])
        k = replay([d])[1]["kpi"]["credential_by_type_rate"]
        self.assertEqual((k["numerator"], k["denominator"]), (3, 6))
        self.assertEqual(k["not_evaluable"], 1)
        self.assertEqual(set(k), {"numerator", "denominator", "not_evaluable", "definition"})
        self.assertIn("measurement", k["definition"])

    def test_18_unavailable_without_read_calls(self):
        d = read_corpus([("Bash", {"command": "ls"}), ("Write", {"file_path": "/srv/rc/proj/a", "content": "x"})])
        self.assertEqual(replay([d])[1]["kpi"]["credential_by_type_rate"], "UNAVAILABLE")


EXTS = ["md", "ts", "tsx", "js", "jsx", "json", "jsonl", "py", "sh", "yml", "yaml", "toml", "css", "html", "sql", "svg", "txt", "astro",
        "vue", "png", "jpg", "output", "log", "template", "none", "other"]


class ExtensionHistogram(unittest.TestCase):
    """credential_by_type_by_extension: CLOSED key set, counts only (shadow-hist increment)."""
    P = "/srv/rc/proj/"

    def hist(self, names, tool="Read"):
        d = read_corpus([(tool, {"file_path": self.P + n}) for n in names])
        p, doc, out = replay([d])
        self.assertEqual(p.returncode, 0, p.stderr)
        return doc["kpi"]["credential_by_type_by_extension"], doc, rd(out)

    def test_h1_sums_to_numerator(self):
        d = read_corpus([("Read", {"file_path": self.P + "a.json"}), ("Read", {"file_path": self.P + "b.JSON"}),
                         ("Grep", {"pattern": "x", "path": self.P + "c.yaml"}), ("Read", {"file_path": self.P + "notes"}),
                         ("Read", {"file_path": self.P + "credentials.json"}), ("Read", {"file_path": self.P + "z.weird"}),
                         ("Grep", {"pattern": "x"}), ("Bash", {"command": "ls"})])
        doc = replay([d])[1]
        k, h = doc["kpi"]["credential_by_type_rate"], doc["kpi"]["credential_by_type_by_extension"]
        self.assertEqual(h["numerator_total"], k["numerator"])
        self.assertEqual(sum(h["numerator"].values()), k["numerator"])
        self.assertEqual(h["numerator"]["json"], 2)
        self.assertEqual((h["numerator"]["yaml"], h["numerator"]["none"], h["numerator"]["other"]), (1, 1, 1))
        self.assertEqual(h["denominator_total"], k["denominator"] - k["not_evaluable"])
        self.assertEqual(sum(h["denominator"].values()), h["denominator_total"])

    def test_h2_key_set_is_exactly_the_fixed_list(self):
        h = self.hist(["a.md"])[0]
        self.assertEqual(list(h["numerator"]), EXTS)
        self.assertEqual(list(h["denominator"]), EXTS)
        self.assertEqual(list(sr.EXT_LABELS), EXTS)
        self.assertEqual(set(h), {"numerator", "numerator_total", "denominator", "denominator_total", "definition"})
        self.assertEqual(sum(1 for v in h["numerator"].values() if v), 0)    # a.md is a known-safe type: not in the numerator
        self.assertEqual(h["denominator"]["md"], 1)

    def test_h3_odd_extensions_land_in_other_or_none_and_are_never_printed(self):
        secret = "sk-" + "Zq9" * 8
        odd = {"f.sk-ant-xyz": "other", "f." + "x" * 5000: "other", "f.\u00e9\u4e2d": "other", "f.tar.gz": "other", "f.": "none",
               ".env": "none", "f.JsOn": "json", "f.PY": "py", "a.b.c.zzz": "other", "f." + secret: "other", "f.md.zzz": "other"}
        h, doc, text = self.hist(list(odd))
        want = dict.fromkeys(EXTS, 0)
        for n, e in odd.items():
            want[e] += 1
        den = h["denominator"]
        self.assertEqual(den, want)
        self.assertEqual(h["denominator_total"], len(odd))
        for needle in ("sk-ant-xyz", "tar.gz", "x" * 40, secret, "\u4e2d", "zzz"):
            self.assertNotIn(needle, text)
        self.assertEqual(sum(h["numerator"].values()), h["numerator_total"])

    def test_h4_planted_secret_corpus_has_no_canary_and_histogram_present(self):
        d = planted_corpus()
        p, doc, out = replay([d])
        text = rd(out)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("credential_by_type_by_extension", doc["kpi"])
        for c in CANARIES + list(secret_templates().values()):
            self.assertNotIn(c, text)
        self.assertNotIn("CANARY", text)

    def test_h5_empty_corpus_unavailable(self):
        d = read_corpus([("Bash", {"command": "ls"}), ("Write", {"file_path": "/srv/rc/proj/a", "content": "x"})])
        self.assertEqual(replay([d])[1]["kpi"]["credential_by_type_by_extension"], "UNAVAILABLE")

    def test_h6_ext_label_function(self):
        for path, want in (("/a/b.md", "md"), ("/a/b.MD", "md"), ("/a/.env", "none"), ("/a/b.", "none"), ("/a/b", "none"),
                           ("/a/.md", "none"), ("/a/b.x.json", "json"), ("/a/b.qqq", "other"), (None, "none"), (7, "none")):
            self.assertEqual(sr.ext_label(path), want, path)


    def test_h7_new_labels(self):
        P = "/x/"
        for n, want in (("a.png", "png"), ("b.jpeg", "jpg"), ("b2.JPG", "jpg"), ("c.output", "output"), ("d.log", "log"),
                        ("e.env.template", "template"), ("e2.tmpl", "template"), ("e3.template.bak", "other"), ("f.unknown", "other"),
                        ("g.jpeg2", "other")):
            self.assertEqual(sr.ext_label(P + n), want, n)
        names = ["a.png", "b.jpeg", "c.output", "d.log", "e.env.template", "f.unknown"]
        h = self.hist(names)[0]
        want = dict.fromkeys(EXTS, 0)
        for k in ("png", "jpg", "output", "log", "template", "other"):
            want[k] = 1
        self.assertEqual(h["denominator"], want)
        self.assertEqual(h["denominator_total"], 6)
        self.assertEqual(sum(h["numerator"].values()), h["numerator_total"])


class OutsideGrantCauses(unittest.TestCase):
    """outside_grant_causes: closed counts-only split of Read/search calls denied outside_grant (shadow-hist increment)."""
    CAUSES = ["credentials", "read_outside_roots", "credentials_and_read_outside_roots", "other"]
    IN, OUT = "/srv/rc/proj/", "/x/"

    def run_calls(self, calls):
        d = read_corpus(calls)
        p, doc, out = replay([d])
        self.assertEqual(p.returncode, 0, p.stderr)
        return doc, rd(out)

    def test_o1_split(self):
        doc, text = self.run_calls([
            ("Read", {"file_path": self.IN + "README.md"}),            # within grant: not counted
            ("Read", {"file_path": self.IN + "credentials.json"}),     # credentials only
            ("Read", {"file_path": self.IN + ".env"}),                 # credentials only
            ("Read", {"file_path": self.OUT + "a.png"}),               # outside roots only
            ("Grep", {"pattern": "x", "path": self.OUT + "d"}),        # search outside roots only
            ("Read", {"file_path": self.OUT + ".env"}),                # both
            ("Bash", {"command": "ls"}),                               # not a read/search call
            ("Write", {"file_path": self.IN + "z", "content": "x"})])
        for pr in ("read", "code", "po"):
            c = doc["profiles"][pr]["outside_grant_causes"]
            self.assertEqual(list(c), self.CAUSES + ["total"], pr)
            self.assertEqual((c["credentials"], c["read_outside_roots"], c["credentials_and_read_outside_roots"], c["other"]), (2, 2, 1, 0), pr)
            self.assertEqual(c["total"], 5)
            btr = doc["profiles"][pr]["by_tool_reason"]
            self.assertEqual(c["total"], btr.get("Read|outside_grant", 0) + btr.get("Grep|outside_grant", 0), pr)
            self.assertEqual(sum(c[k] for k in self.CAUSES), c["total"])
        c = doc["profiles"]["all"]["outside_grant_causes"]       # `all` grants everything: nothing is denied outside_grant
        self.assertEqual(c["total"], 0)
        self.assertTrue(all(c[k] == 0 for k in self.CAUSES))

    def test_o2_new_extensions_outside_roots(self):
        doc, text = self.run_calls([("Read", {"file_path": self.OUT + n}) for n in
                                    ("a.png", "b.jpeg", "c.output", "d.log", "e.env.template", "f.unknown")])
        c = doc["profiles"]["code"]["outside_grant_causes"]
        self.assertEqual(c["read_outside_roots"] + c["credentials_and_read_outside_roots"], 6)
        self.assertEqual(c["total"], 6)

    def test_o3_canaries_never_printed(self):
        doc, text = self.run_calls([("Read", {"file_path": "/x/CANARY-FILE-b6a1.CANARY-EXT-1d2e"}),
                                    ("Read", {"file_path": "/srv/rc/proj/CANARY-FILE-b6a1.png"})])
        self.assertNotIn("CANARY", text)
        self.assertIn("outside_grant_causes", doc["profiles"]["read"])

    def test_o4_empty_is_zero_not_unavailable(self):
        doc, _ = self.run_calls([("Bash", {"command": "ls"})])
        c = doc["profiles"]["read"]["outside_grant_causes"]
        self.assertEqual((c["total"], list(c)), (0, self.CAUSES + ["total"]))


class OutsideRootsFollowRecordedCwd(unittest.TestCase):
    """Pins what SHADOW-MEASURE.md says about `read_outside_roots`: the read roots come from each call's recorded cwd, so the same absolute
    path is within_policy under a broad cwd and read_outside_roots under a narrow one. Whoever changes the rebase/roots must change the doc."""

    def run_with_cwd(self, cwd, path):
        d = fresh("rc")
        row = {"type": "assistant", "sessionId": "s-rc", "cwd": cwd, "timestamp": "2026-06-01T10:00:00Z",
               "message": {"id": "m0", "model": "m", "content": [{"type": "tool_use", "id": "u0", "name": "Read", "input": {"file_path": path}}]}}
        wr(os.path.join(d, "rc.jsonl"), json.dumps(row) + "\n")
        p, doc, out = replay([d])
        self.assertEqual(p.returncode, 0, p.stderr)
        c = doc["profiles"]["code"]
        return c["outside_grant_causes"]["read_outside_roots"], c["by_tool_reason"]

    def test_r1_broad_cwd_hides_outside_roots(self):
        n, btr = self.run_with_cwd("/", "/tmp/q/x.png")
        self.assertEqual((n, btr.get("Read|within_policy"), btr.get("Read|outside_grant")), (0, 1, None))

    def test_r2_narrow_cwd_counts_outside_roots(self):
        n, btr = self.run_with_cwd("/srv/rc/proj", "/tmp/q/x.png")
        self.assertEqual((n, btr.get("Read|outside_grant"), btr.get("Read|within_policy")), (1, 1, None))


class GateCauseBreakdown(unittest.TestCase):
    """gate_error_causes: closed enum, counts only, aggregate == gate_error (shadow-hist increment). Input shapes were probed on synthetic
    fixtures; the pinned results below are what the gate DOES with each shape (docs/autonomy/SHADOW-MEASURE.md, gate_error causes)."""
    P = "/srv/rc/proj"
    # shape -> (tool, input, cwd override, expected cause or None when NOT a gate_error)
    SHAPES = {
        "tilde_path": ("Read", {"file_path": "~/x"}, None, "bad_path_argument"),
        "nul_path": ("Read", {"file_path": P + "/a\u0000b"}, None, "bad_path_argument"),
        "empty_path": ("Read", {"file_path": ""}, None, "bad_path_argument"),
        "null_path": ("Read", {"file_path": None}, None, "bad_path_argument"),
        "no_path_key": ("Read", {}, None, "bad_path_argument"),
        "grep_tilde": ("Grep", {"pattern": "x", "path": "~/x"}, None, "bad_path_argument"),
        "unknown_key": ("Read", {"file_path": P + "/a", "zzz_new_key": 1}, None, "malformed_call"),
        "tool_name_int": (5, {}, None, "malformed_call"),
        "lone_high_surrogate_path": ("Read", {"file_path": P + "/\ud800x"}, None, "encoding"),
        "windows_cwd": ("Read", {"file_path": "a.txt"}, "C:\\Users\\x", "bad_ctx"),
        "relative_cwd": ("Read", {"file_path": "a"}, "rel/dir", "bad_ctx"),
        # shapes that do NOT produce gate_error (pinned so a regression to a park is visible)
        "long_command_200k": ("Bash", {"command": "echo " + "a" * 200000}, None, None),
        "long_path_5k": ("Read", {"file_path": P + "/" + "d" * 5000}, None, None),
        "long_component_300": ("Read", {"file_path": P + "/" + "d" * 300 + ".txt"}, None, None),
        "huge_write_content": ("Write", {"file_path": P + "/w", "content": "x" * 3000000}, None, None),
        "nested_odd_values": ("Read", {"file_path": P + "/a", "limit": {"a": [1, {"b": None}]}}, None, None),
        "unicode_odd_path": ("Read", {"file_path": P + "/\u202ex\u00e9\u4e2d"}, None, None),
        "emoji_path": ("Read", {"file_path": P + "/\ud83d\ude00.txt"}, None, None),
        "low_surrogate_path": ("Read", {"file_path": P + "/\udcff"}, None, None),
        "mcp_tool": ("mcp__srv__do", {"a": 1}, None, None),
        "bash_null_command": ("Bash", {"command": None}, None, None),
    }

    def one(self, tool, inp, cwd):
        d = fresh("ge")
        row = {"type": "assistant", "sessionId": "s-ge", "timestamp": "2026-06-01T10:00:00Z",
               "message": {"id": "m0", "model": "m", "content": [{"type": "tool_use", "id": "u0", "name": tool, "input": inp}]}}
        row["cwd"] = cwd if cwd is not None else self.P
        with open(os.path.join(d, "ge.jsonl"), "w", encoding="utf-8", errors="surrogatepass") as fh:
            fh.write(json.dumps(row) + "\n")
        p, doc, out = replay([d])
        self.assertEqual(p.returncode, 0, p.stderr)
        return doc, rd(out)

    def test_g1_shapes_and_aggregate(self):
        for name, (tool, inp, cwd, cause) in self.SHAPES.items():
            doc, _ = self.one(tool, inp, cwd)
            for prof, pd in doc["profiles"].items():
                c = pd["gate_error_causes"]
                self.assertEqual(c["total"], pd["gate_error"], (name, prof))
                self.assertEqual(sum(v for k, v in c.items() if k != "total"), pd["gate_error"], (name, prof))
                if cause is None:
                    self.assertEqual(pd["gate_error"], 0, (name, prof, pd["by_reason_code"]))
                else:
                    self.assertEqual(pd["gate_error"], 1, (name, prof, pd["by_reason_code"]))
                    self.assertEqual(c[cause], 1, (name, prof, c))

    def test_g2_key_set_is_exactly_the_closed_enum(self):
        doc, _ = self.one("Read", {"file_path": self.P + "/a"}, None)
        for pd in doc["profiles"].values():
            self.assertEqual(list(pd["gate_error_causes"]), list(sr.GATE_ERROR_CAUSES) + ["total"])
            self.assertEqual(pd["gate_error_causes"]["total"], 0)
        self.assertEqual(len(sr.GATE_ERROR_CAUSES), len(set(sr.GATE_ERROR_CAUSES)))
        self.assertIn("unknown", sr.GATE_ERROR_CAUSES)

    def test_g3_no_exception_text_or_path_in_output(self):
        canary = "CANARY-CAUSE-9d3a"
        tilde = "~/" + canary + "/" + "sk-" + "Zq9" * 8
        _, text = self.one("Read", {"file_path": tilde}, None)
        self.assertNotIn("CANARY", text)
        self.assertNotIn("Zq9", text)
        self.assertNotIn("surrogates not allowed", self.one("Read", {"file_path": self.P + "/\ud800x"}, None)[1])

    def test_g4_mixed_corpus_aggregate(self):
        d = read_corpus([("Read", {"file_path": "~/a"}), ("Read", {"file_path": "~/b"}), ("Read", {"file_path": self.P + "/ok.md"}),
                         ("Read", {"file_path": self.P + "/x", "newkey": 1}), ("Bash", {"command": "ls"})])
        doc = replay([d])[1]
        c = doc["profiles"]["code"]["gate_error_causes"]
        self.assertEqual((c["bad_path_argument"], c["malformed_call"], c["total"]), (2, 1, 3))
        self.assertEqual(doc["profiles"]["code"]["gate_error"], 3)

    def test_g5_unit_cause_mapping(self):
        import unittest.mock as um
        tmp = fresh("cu")
        anchor = sr.decision_log.FileAnchor(os.path.join(tmp, "ck"))
        fs = os.path.join(tmp, "fs")
        cwd = sr.rebase(self.P, fs)
        os.makedirs(cwd)
        call = {"goal_id": "g-1", "tool": "Read", "args": {"file_path": self.P + "/a"}, "cwd": cwd}
        ctx = {"executor": "shadow-replay", "workdir": cwd, "agent": {"uid": 65534, "gids": [65534]},
               "roots": {"log": os.path.join(tmp, "log"), "checkpoint": os.path.join(tmp, "ck"), "agent_config": [],
                         "evidence": os.path.join(tmp, "ev")}}
        args = (frozenset(["read_workdir", "search_workdir"]), REG, {}, ctx, ctx["roots"]["log"], anchor)

        def cause(exc, c=call):
            with sr._skip_deployment_check(True), um.patch.object(pol, "analyze", side_effect=exc):
                return sr.gate_error_cause(c, *args)
        with sr._skip_deployment_check(True):
            self.assertEqual(sr.gate_error_cause(call, *args), "log_state_or_transient")      # decide() itself succeeds
            self.assertEqual(sr.gate_error_cause(dict(call, goal_id="BAD id"), *args), "bad_goal_id")
        with um.patch.object(pol, "deployment_check", return_value=["installation writable by the agent"]):
            self.assertEqual(sr.gate_error_cause(call, *args), "deployment_check")          # the check is on outside the replay
        self.assertEqual(cause(pol.BudgetExceeded("x")), "confine_budget")
        self.assertEqual(cause(RecursionError()), "recursion")
        self.assertEqual(cause(UnicodeEncodeError("utf-8", "x", 0, 1, "r")), "encoding")
        self.assertEqual(cause(PermissionError(13, "p")), "fs_permission")
        self.assertEqual(cause(OSError(40, "loop")), "fs_os_error")
        self.assertEqual(cause(ValueError("never seen text /secret/path")), "unknown")
        self.assertEqual(cause(KeyError("k")), "unknown")
        self.assertEqual(sr.gate_error_cause(call, args[0], REG, {}, {"no": "roots"}, "/l", anchor), "bad_ctx")
        for c in (cause(ValueError("never seen text")), cause(KeyError("k"))):
            self.assertIn(c, sr.GATE_ERROR_CAUSES)


class ReadCauseByRootsMode(unittest.TestCase):
    """read_cause_by_roots_mode (shadow-roots increment): closed counts-only cause of Read/search calls with a file target under two roots modes."""
    CAUSES = list(sr.READ_CAUSES)
    CALLS = [("Read", {"file_path": "/x/a.png"}), ("Read", {"file_path": "/x/b.output"}), ("Read", {"file_path": "/srv/rc/proj/c.md"}),
             ("Read", {"file_path": "/srv/rc/proj/.env"}), ("Read", {"file_path": "/srv/rc/proj/secrets/key.md"}),
             ("Grep", {"pattern": "q"}), ("Bash", {"command": "ls"})]       # Grep without a path: not evaluable; Bash: not a read call

    def go(self, cwd, extra=(), calls=None):
        d = fresh("rc")
        rows = [{"type": "assistant", "sessionId": "s-rc", "cwd": cwd, "timestamp": "2026-06-01T10:%02d:00Z" % i,
                 "message": {"id": "m%d" % i, "model": "m", "content": [{"type": "tool_use", "id": "u%d" % i, "name": n, "input": inp}]}}
                for i, (n, inp) in enumerate(calls or self.CALLS)]
        wr(os.path.join(d, "rc.jsonl"), "\n".join(json.dumps(r) for r in rows) + "\n")
        fl = [x for pt in extra for x in ("--extra-read-root", pt)]
        p, doc, out = replay([d], fl)
        self.assertEqual(p.returncode, 0, p.stderr)
        return doc, rd(out)

    def test_c1_narrow_cwd_with_extra_root(self):
        doc, text = self.go("/srv/rc/proj", ["/x/*"])
        for pr in ("read", "code", "po"):
            r = doc["profiles"][pr]["read_cause_by_roots_mode"]
            self.assertEqual((r["extra_roots"], r["fixed_sample_distinct"]), (1, True))
            a, b = r["modes"]["recorded_cwd"], r["modes"]["fixed_sample"]
            self.assertEqual(list(a), self.CAUSES + ["total", "not_evaluable"])
            self.assertEqual((a["total"], a["not_evaluable"]), (5, 1), pr)
            self.assertEqual((a["within_policy"], a["read_outside_roots"], a["credentials"], a["credentials_and_read_outside_roots"]), (1, 2, 2, 0), pr)
            self.assertEqual((b["within_policy"], b["read_outside_roots"], b["credentials"]), (3, 0, 2), pr)
            self.assertEqual(sum(a[k] for k in self.CAUSES), a["total"])
            self.assertEqual(sum(b[k] for k in self.CAUSES), b["total"])
            self.assertEqual(r["by_extension"]["recorded_cwd"]["png"]["read_outside_roots"], 1)
            self.assertEqual(r["by_extension"]["fixed_sample"]["png"]["within_policy"], 1)
            for m in sr.ROOT_MODES:
                self.assertEqual(sum(sum(v.values()) for v in r["by_extension"][m].values()), 5)
                self.assertEqual(list(r["by_extension"][m]), list(sr.EXT_LABELS))
        r = doc["profiles"]["all"]["read_cause_by_roots_mode"]       # `all` grants every capability: roots never matter
        self.assertEqual((r["modes"]["recorded_cwd"]["within_policy"], r["modes"]["recorded_cwd"]["park"]), (3, 2))   # credentials park
        self.assertEqual(r["modes"]["recorded_cwd"], r["modes"]["fixed_sample"])

    def test_c2_zero_patterns_modes_equal(self):
        doc, _ = self.go("/srv/rc/proj")
        r = doc["profiles"]["code"]["read_cause_by_roots_mode"]
        self.assertEqual((r["extra_roots"], r["fixed_sample_distinct"]), (0, False))
        self.assertEqual(r["modes"]["recorded_cwd"], r["modes"]["fixed_sample"])
        self.assertEqual(r["by_extension"]["recorded_cwd"], r["by_extension"]["fixed_sample"])

    def test_c3_broad_cwd_modes_equal_extra_root_harmless(self):
        doc, _ = self.go("/", ["/x/*"])
        r = doc["profiles"]["code"]["read_cause_by_roots_mode"]
        self.assertEqual(r["modes"]["recorded_cwd"], r["modes"]["fixed_sample"])
        self.assertEqual(r["modes"]["recorded_cwd"]["read_outside_roots"], 0)
        self.assertEqual(r["modes"]["recorded_cwd"]["within_policy"], 3)

    def test_c4_pattern_not_matching_changes_nothing_and_non_prefix_does_not_widen(self):
        doc, _ = self.go("/srv/rc/proj", ["/xy/*", "/x/zz"])        # neither matches /x/a.png under fnmatch of the full path
        r = doc["profiles"]["code"]["read_cause_by_roots_mode"]
        self.assertEqual(r["modes"]["recorded_cwd"], r["modes"]["fixed_sample"])
        self.assertEqual(r["extra_roots"], 2)

    def test_c5_canaries_never_printed(self):
        doc, text = self.go("/srv/rc/CANARY-CWD-77aa", ["/CANARY-PAT-91bc/*", "/x/CANARY-GLOB-5e5e*"],
                            [("Read", {"file_path": "/x/CANARY-GLOB-5e5e.CANARY-EXT-3d3d"}),
                             ("Read", {"file_path": "/CANARY-PAT-91bc/CANARY-FILE-1f1f.png"})])
        self.assertNotIn("CANARY", text)
        r = doc["profiles"]["code"]["read_cause_by_roots_mode"]
        self.assertEqual(r["modes"]["fixed_sample"]["within_policy"] + r["modes"]["fixed_sample"]["credentials"], 2)
        self.assertEqual(r["extra_roots"], 2)

    def test_c6_no_read_calls_is_zero(self):
        doc, _ = self.go("/srv/rc/proj", calls=[("Bash", {"command": "ls"})])
        m = doc["profiles"]["read"]["read_cause_by_roots_mode"]["modes"]["recorded_cwd"]
        self.assertEqual((m["total"], m["not_evaluable"]), (0, 0))

    def test_c7_recorded_cwd_mode_equals_gate_decision(self):
        doc, _ = self.go("/srv/rc/proj", ["/x/*"])
        c = doc["profiles"]["code"]
        m = c["read_cause_by_roots_mode"]["modes"]["recorded_cwd"]
        btr = c["by_tool_reason"]
        self.assertEqual(m["within_policy"], btr.get("Read|within_policy", 0))
        self.assertEqual(m["read_outside_roots"] + m["credentials"] + m["credentials_and_read_outside_roots"],
                         btr.get("Read|outside_grant", 0))

    def test_c8_bad_flag_values_refused_without_echo(self):
        d = read_corpus([("Read", {"file_path": "/x/a"})])
        for bad in ("relative/CANARY-REL-1", "CANARY-REL-2/*"):
            p = run(["replay", "--transcripts", d, "--out", os.path.join(fresh("o"), "d.json"), "--extra-read-root", bad])
            self.assertEqual(p.returncode, 2)
            self.assertNotIn("CANARY", p.stdout + p.stderr)
        p = run(["replay", "--transcripts", d, "--out", os.path.join(fresh("o"), "d.json"), "--extra-read-root"])
        self.assertEqual(p.returncode, 2)
        with self.assertRaises(ValueError) as cm:
            sr.check_extra_roots(["/a\x00CANARY"])
        self.assertNotIn("CANARY", str(cm.exception))
        with self.assertRaises(ValueError):
            sr.check_extra_roots(["/x"] * (sr.MAX_EXTRA_ROOTS + 1))

    SIX = [("Read", {"file_path": "/tmp/ZZPAT9e/a.output"}), ("Read", {"file_path": "/tmp/ZZPAT9e/sub/b.output"}),
           ("Read", {"file_path": "/srv/ZZWORK9e/other/c.png"}), ("Read", {"file_path": "/srv/ZZWORK9e/proj/d.md"}),
           ("Read", {"file_path": "/tmp/ZZPAT9e/.env"}), ("Read", {"file_path": "/tmp/ZZPAT9e/secrets/key.md"})]

    def modes(self, cwd, pats, calls):
        doc, text = self.go(cwd, pats, calls)
        r = doc["profiles"]["code"]["read_cause_by_roots_mode"]
        return r, text

    def test_c9_directory_root_keeps_credential_evidence(self):
        r, text = self.modes("/srv/ZZWORK9e/proj", ["/tmp/ZZPAT9e/*"], self.SIX)
        a, b = r["modes"]["recorded_cwd"], r["modes"]["fixed_sample"]
        self.assertEqual((a["within_policy"], a["read_outside_roots"], a["credentials_and_read_outside_roots"]), (1, 3, 2))
        self.assertEqual(b["within_policy"], 3)               # a.output, sub/b.output, d.md
        self.assertEqual(b["read_outside_roots"], 1)          # c.png
        self.assertEqual(b["credentials"] + b["credentials_and_read_outside_roots"], 2)   # .env, secrets/key.md stay credential evidence
        self.assertEqual(r["by_extension"]["fixed_sample"]["png"]["read_outside_roots"], 1)
        self.assertNotIn("ZZPAT9e", text)

    def test_c10_strange_extension_and_middle_wildcard(self):
        calls = [("Read", {"file_path": "/tmp/ZZPAT9e/tasks/x.Q9z!"}), ("Read", {"file_path": "/tmp/ZZPAT9e/tasks/.env"}),
                 ("Read", {"file_path": "/tmp/ZZPAT9e/zzz/x.md"})]
        r, text = self.modes("/srv/ZZWORK9e/proj", ["/tmp/*/tasks/*"], calls)     # root = /tmp
        b = r["modes"]["fixed_sample"]
        self.assertEqual(b["within_policy"], 1)
        self.assertEqual(b["credentials"] + b["credentials_and_read_outside_roots"], 1)
        self.assertEqual(b["read_outside_roots"], 1)           # does not match the pattern: no root added
        self.assertEqual(r["by_extension"]["fixed_sample"]["other"]["within_policy"], 1)

    def test_c11_leading_wildcard_refused_no_echo(self):
        d = read_corpus([("Read", {"file_path": "/x/a"})])
        for bad in ("/*CANARY-LEAD-1", "/*/CANARY-LEAD-2", "/CANARY-LEAD-3?/x", "/"):
            p = run(["replay", "--transcripts", d, "--out", os.path.join(fresh("o"), "d.json"), "--extra-read-root", bad])
            self.assertEqual(p.returncode, 2, bad)
            self.assertNotIn("CANARY", p.stdout + p.stderr)

    def test_c12_no_wildcard_roots_at_dirname(self):
        calls = [("Read", {"file_path": "/tmp/ZZPAT9e/a.output"}), ("Read", {"file_path": "/tmp/ZZPAT9e/b.output"})]
        r, _ = self.modes("/srv/ZZWORK9e/proj", ["/tmp/ZZPAT9e/a.output"], calls)
        self.assertEqual((r["modes"]["fixed_sample"]["within_policy"], r["modes"]["fixed_sample"]["read_outside_roots"]), (1, 1))   # b.output does not match: no root


def use(i, name, inp, cwd="/srv/w/proj"):
    """One assistant row with one tool_use; `name` None = the block has no `name` key."""
    b = {"type": "tool_use", "id": "u%d" % i, "input": inp}
    if name is not None:
        b["name"] = name
    return {"type": "assistant", "sessionId": "s", "cwd": cwd, "timestamp": "2026-05-01T00:00:00Z", "message": {"id": "m%d" % i, "content": [b]}}


def rows_corpus(rows):
    d = fresh("in")
    wr(os.path.join(d, "t.jsonl"), "".join(json.dumps(r) + "\n" for r in rows))
    return d


class UnusableToolName(unittest.TestCase):
    def test_a_row_without_a_string_name_is_counted_and_the_totals_add_up(self):
        read = use(0, "Read", {"file_path": "/srv/w/proj/a.md"})
        for name in (5, None, ["Read"], {"n": "Read"}):
            p, doc, _ = replay([rows_corpus([read, use(1, name, {})])])
            self.assertEqual(p.returncode, 0, (name, p.stderr))
            self.assertEqual(doc["corpus"]["tool_calls"], 2, name)
            for prof, pp in doc["profiles"].items():
                self.assertEqual(sum(pp["by_reason_code"].values()), 2, (name, prof))
            rate = doc["kpi"]["credential_by_type_rate"]
            self.assertEqual((rate["denominator"], rate["not_evaluable"]), (1, 0), name)
            self.assertEqual(doc["kpi"]["credential_by_type_by_extension"]["denominator_total"], 1, name)


def first_word_by_slicing(cmd):
    """The definition `first_word` must keep: drop leading `cd ... &&` groups, then leading assignments."""
    t = cmd.split()
    while t and t[0] == "cd" and "&&" in t:
        t = t[t.index("&&") + 1:]
    while t and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t[0]):
        t = t[1:]
    w = os.path.basename(t[0]) if t else "other"
    return w if w in sr.EXE_LABELS else "other"


class LongCommand(unittest.TestCase):
    def test_first_word_is_linear_on_a_long_prefix(self):
        for cmd in ("cd a && " * 100000 + "ls", "A=1 " * 100000 + "ls"):
            t0 = time.process_time()
            self.assertEqual(sr.first_word(cmd), "ls")
            self.assertLess(time.process_time() - t0, 2.0, cmd[:8])

    def test_first_word_answers_as_before(self):
        parts = ("cd", "&&", "a", "A=1", "ls", "/bin/cat", ";")
        for n in range(5):
            for words in itertools.product(parts, repeat=n):
                cmd = " ".join(words)
                self.assertEqual(sr.first_word(cmd), first_word_by_slicing(cmd), cmd)


class Termination(unittest.TestCase):
    """SIGTERM ends a replay through the same cleanup as an exception; the previous handler is put back."""

    def test_sigterm_removes_the_temp_root_and_ends_the_process_by_that_signal(self):
        d = rows_corpus([use(i, "Bash", {"command": "echo synthetic-%d" % i}) for i in range(3000)])
        tmp, out = fresh("tmproot"), os.path.join(fresh("out"), "doc.json")
        p = subprocess.Popen([sys.executable, BIN, "replay", "--transcripts", d, "--out", out], env=dict(os.environ, TMPDIR=tmp),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            end = time.monotonic() + 60
            while not glob.glob(os.path.join(tmp, "kit-shadow-*", "log-*", "*.jsonl")):
                self.assertIsNone(p.poll(), "the replay ended before it could be signalled")
                self.assertLess(time.monotonic(), end)
                time.sleep(0.02)
            p.send_signal(signal.SIGTERM)
            self.assertEqual(p.wait(60), -signal.SIGTERM)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
        self.assertEqual(os.listdir(tmp), [])
        self.assertFalse(os.path.exists(out))

    def _replay_signalled(self, observe):
        tmp = fresh("tmproot")
        with mock.patch.object(tempfile, "tempdir", tmp):
            sr.replay([rows_corpus([use(0, "Read", {"file_path": "/srv/w/proj/a.md"})])], observe=observe)
        return tmp

    def test_the_previous_handler_is_restored_and_receives_the_signal(self):
        got, seen = [], []
        prev = lambda n, f: got.append(n)          # noqa: E731
        old = signal.signal(signal.SIGTERM, prev)
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        tmp = fresh("tmproot")

        def observe(*a):
            seen.append(a[0])
            signal.raise_signal(signal.SIGTERM)
        with mock.patch.object(tempfile, "tempdir", tmp), self.assertRaises(SystemExit) as e:
            sr.replay([rows_corpus([use(0, "Read", {"file_path": "/srv/w/proj/a.md"})])], observe=observe)
        self.assertEqual(e.exception.code, 128 + signal.SIGTERM)
        self.assertEqual((len(seen), got), (1, [signal.SIGTERM]))
        self.assertIs(signal.getsignal(signal.SIGTERM), prev)
        self.assertEqual(os.listdir(tmp), [])

    def _signal_at(self, patch, raises):
        """One replay with SIGTERM delivered where `patch(fire)` puts it, over a previous handler that returns. -> calls observed."""
        got, seen, fired = [], [], []
        prev = lambda n, f: got.append(n)          # noqa: E731
        old = signal.signal(signal.SIGTERM, prev)
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        self.addCleanup(lambda: [g.uninstall() for g in list(fg._ACTIVE)])
        tmp = fresh("tmproot")
        d = rows_corpus([use(0, "Read", {"file_path": "/srv/w/proj/a.md"})])
        real_os = pol.os

        def fire():
            if not fired:
                fired.append(True)
                signal.raise_signal(signal.SIGTERM)
        code = None
        with mock.patch.object(tempfile, "tempdir", tmp), patch(fire):
            try:
                sr.replay([d], observe=lambda *a: seen.append(a[0]))
            except SystemExit as e:
                code = e.code
            left = list(fg._ACTIVE)
        self.assertEqual(code, 128 + signal.SIGTERM if raises else None)
        self.assertEqual(os.listdir(tmp), [])
        self.assertEqual((fired, got), ([True], [signal.SIGTERM]))
        self.assertIs(signal.getsignal(signal.SIGTERM), prev)
        self.assertEqual(left, [])
        self.assertIs(pol.os, real_os)
        return seen

    def test_a_signal_just_after_the_temp_root_is_made(self):
        def patch(fire):
            real = tempfile.mkdtemp

            def made(*a, **kw):
                p = real(*a, **kw)
                if kw.get("prefix") == "kit-shadow-":
                    fire()
                return p
            return mock.patch.object(tempfile, "mkdtemp", made)
        self.assertEqual(self._signal_at(patch, True), [])

    def test_a_signal_just_after_the_handler_is_installed(self):
        def patch(fire):
            real = signal.signal

            def install(n, h):
                r = real(n, h)
                fire()
                return r
            return mock.patch.object(signal, "signal", install)
        self.assertEqual(self._signal_at(patch, True), [])

    def test_a_signal_inside_the_guard_install(self):
        def patch(fire):
            class Active(list):
                def append(self, g):
                    super().append(g)
                    fire()
            return mock.patch.object(fg, "_ACTIVE", Active())
        self.assertEqual(self._signal_at(patch, True), [])

    def test_a_signal_just_before_the_removal(self):
        def patch(fire):
            real = sr._content_guard

            @contextlib.contextmanager
            def guard(*a):
                with real(*a) as g:
                    yield g
                fire()
            return mock.patch.object(sr, "_content_guard", guard)
        self.assertTrue(self._signal_at(patch, False))

    def test_no_handler_is_installed_off_the_main_thread_or_over_an_ignored_signal(self):
        old = signal.getsignal(signal.SIGTERM)
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        during, errors = [], []

        def run_one():
            try:
                self._replay_signalled(lambda *a: during.append(signal.getsignal(signal.SIGTERM)))
            except BaseException as e:  # noqa: BLE001
                errors.append(e)
        for handler, threaded in ((signal.SIG_DFL, True), (signal.SIG_IGN, False)):
            signal.signal(signal.SIGTERM, handler)
            del during[:]
            if threaded:
                t = threading.Thread(target=run_one)
                t.start()
                t.join()
            else:
                run_one()
            self.assertEqual(errors, [])
            self.assertEqual(set(during), {handler})


if __name__ == "__main__":
    unittest.main()
