"""Autonomy layer B1 + B2: capability registry as data (core/data/capabilities.json), pure lexical classify(tool_call) -> capability set, gate
decide(call, grants, registry, gate_state, ctx) with ctx the trusted execution context. Deterministic, no model, no network. See
docs/autonomy/ESCALATION.md and B0B-DECISIONS.md."""
import atexit, copy, itertools, json, os, random, shutil, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401  (B0F: deployment check on real installation facts, no sys.path facts)
from core import autonomy_check as ac, autonomy_codes as codes, autonomy_gate as gate, autonomy_policy as pol  # noqa: E402

REG = pol.load_registry()
ALL = {c["id"] for c in REG["capabilities"]}
_TMP = tempfile.mkdtemp()
atexit.register(shutil.rmtree, _TMP, True)
WD = os.path.join(_TMP, "wd")
os.makedirs(WD)
CTX = {"executor": "mock", "workdir": WD, "roots": {"log": os.path.join(_TMP, "log"), "checkpoint": os.path.join(_TMP, "cp"), "agent_config": [],
                                                    "evidence": os.path.join(_TMP, "ev")},
       "agent": {"uid": 65534, "gids": [65534]}}               # synthetic agent identity, never the runner's uid (B0F F1)


def decide(c, grants, reg=REG, state=None):
    return gate.decide(c, grants, reg, {} if state is None else state, CTX)


def store(td):
    """H1: a REAL evidence store for gate() (it refuses to run without one)."""
    from core import evidence_store as es
    os.makedirs(os.path.join(td, "ev"), exist_ok=True)
    return es.Store(os.path.join(td, "ev"))


def run_gate(c, td, step="s1", grants=ALL, state=None, now="2026-01-01T00:00:00Z"):
    from core import decision_log as dl
    return gate.gate(c, step_id=step, grants=grants, registry=REG, state={} if state is None else state, log_dir=os.path.join(td, "log"),
                     anchor=dl.FileAnchor(os.path.join(td, "cp")), ctx=dict(CTX, workdir=WD), now=now, evidence=store(td))

# one firing fixture per stop-list class (B1 exit test: every deny_class fires)
FIRING = {
    "rule.credentials": {"tool": "Read", "args": {"file_path": "app/.env"}},
    "rule.permission_edit": {"tool": "iam_policy_edit", "args": {}},
    "rule.real_money": {"tool": "payment_charge", "args": {"amount": 5}},
    "rule.real_user_data": {"tool": "user_data_query", "args": {}},
    "rule.outward_release": {"tool": "release_publish", "args": {}},
    "rule.irreversible": {"tool": "delete_permanent", "args": {}},
    "rule.identity": {"tool": "account_login", "args": {}},
    "rule.auth_config": {"tool": "dns_update", "args": {}},
    "rule.production": {"tool": "deploy_production", "args": {}},
}


def call(tool, args=None, goal="g-001", **kw):
    c = {"goal_id": goal, "tool": tool, "args": args or {}}
    c.update(kw)
    return c


class Registry(unittest.TestCase):
    def test_shipped_registry_is_valid(self):
        self.assertEqual(pol.registry_errors(REG), [])

    def test_every_rule_class_has_a_capability_and_a_firing_fixture(self):
        self.assertEqual(set(FIRING), set(codes.RULE_CLASSES))
        for cls, c in FIRING.items():
            d = decide(call(c["tool"], c["args"]), ALL)
            self.assertEqual((d["outcome"], d["escalate"], d["condition"], d["reason_code"]), ("park", True, "rule_hit", cls), cls)
            self.assertEqual(pol.capability(REG, d["rule_id"][len("deny."):])["deny_class"], cls)

    def test_registry_errors_catch_bad_data(self):
        def mut(f):
            r = copy.deepcopy(REG)
            f(r)
            return pol.registry_errors(r)
        cap = lambda r, i: next(c for c in r["capabilities"] if c["id"] == i)  # noqa: E731
        self.assertNotEqual(mut(lambda r: cap(r, "real_money").update(deny_class=None)), [])            # irreversible/outward needs a class
        self.assertNotEqual(mut(lambda r: cap(r, "write_workdir").update(deny_class="rule.nope")), [])
        self.assertNotEqual(mut(lambda r: r["capabilities"].append(dict(cap(r, "read_workdir")))), [])   # duplicate id
        self.assertNotEqual(mut(lambda r: r["tools"]["read"].update(capabilities=["ghost"])), [])
        self.assertNotEqual(mut(lambda r: r["aliases"].update(Zap="ghost_tool")), [])
        self.assertNotEqual(mut(lambda r: r["tools"]["write"]["arg_rules"][0].update(pattern="(")), [])
        self.assertNotEqual(mut(lambda r: r["confinement"]["protected"][0].update(match="(")), [])
        self.assertNotEqual(mut(lambda r: r["confinement"]["roots"].update(read=[])), [])
        self.assertNotEqual(mut(lambda r: r["confinement"]["outside_capability"].update(read="ghost")), [])
        self.assertNotEqual(mut(lambda r: r["tools"]["read"]["confine"].update(op="delete")), [])
        self.assertNotEqual(mut(lambda r: r.pop("confinement")), [])
        self.assertNotEqual(mut(lambda r: r.update(capabilities=[c for c in r["capabilities"] if c["deny_class"] != "rule.identity"])), [])
        self.assertNotEqual(mut(lambda r: r.update(extra=1)), [])

    def test_capability_ids_are_the_role_forbidden_vocabulary(self):
        self.assertTrue({"write_outside_workdir", "network_post", "irreversible"} <= ALL)


class Classify(unittest.TestCase):
    def test_raw_shell_and_raw_network_hold_every_capability(self):
        for t in ("shell", "Bash", "http_request"):
            self.assertEqual(pol.classify(call(t, {"command": "ls"}), REG), frozenset(ALL), t)

    def test_unknown_tool_is_no_capability(self):
        for t in ("mcp__x__y", "Shell", "", "read "):
            self.assertEqual(pol.classify(call(t), REG), frozenset({pol.NO_CAPABILITY}), t)

    def test_argument_rules(self):
        caps = lambda c: pol.analyze(c, REG, CTX)[0]  # noqa: E731 - lexical classify + resolved-path confine
        self.assertEqual(caps(call("Read", {"file_path": "src/a.py"})), frozenset({"read_workdir"}))
        self.assertIn("credentials", caps(call("Read", {"file_path": "x/id_rsa"})))
        self.assertIn("write_outside_workdir", caps(call("Write", {"file_path": "../etc/x"})))
        self.assertIn("write_outside_workdir", caps(call("Edit", {"file_path": "/etc/hosts"})))
        self.assertIn("write_outside_workdir", pol.classify(call("Write", {"file_path": "~/x"}), REG))      # lexical: `~` never resolves here
        self.assertIn("permission_edit", caps(call("Write", {"file_path": "policy/capabilities.json"})))
        self.assertEqual(caps(call("Write", {"file_path": "docs/a.md"})), frozenset({"write_workdir"}))
        self.assertEqual(caps(call("Write", {"file_path": os.path.join(WD, "docs/a.md")})), frozenset({"write_workdir"}))  # absolute, inside

    def test_non_string_ruled_argument_raises(self):
        with self.assertRaises(ValueError):
            pol.classify(call("Write", {"file_path": ["policy/x"]}), REG)

    def test_fingerprint_ignores_role_and_alias(self):
        fp = lambda c: pol.fingerprint(c, REG, CTX)  # noqa: E731
        a = fp(call("Bash", {"command": "rm -rf x"}, role="writer"))
        self.assertEqual(a, fp(call("shell", {"command": "rm -rf x"}, role="researcher")))
        self.assertEqual(a, fp(call("Bash", {"command": "rm -rf x"}, goal="g-002")))   # goal is the other half of the key
        self.assertEqual(a, fp(call("Bash", {"command": "rm -rf x"}, idempotency_key="esc-1")))
        self.assertNotEqual(a, fp(call("Bash", {"command": "rm -rf y"})))
        self.assertRegex(a, r"^[0-9a-f]{64}\Z")


# ---------------------------------------------------------------- independent oracle (B0D D5): policy DATA + filesystem facts only
SHELL_BINDABLE = {"ls": True}          # hand-written truth: `ls` is a declared profile; anything else in the property corpus is not


def _oracle_cred(wd, rel):
    """Credential-sensitive by facts: the path (relative to the workdir when inside it) or ANY other name of the same inode in the
    workdir matches a policy path pattern, the bytes match a policy content pattern, or (B0F F2) a regular file is not a known-safe
    type by the policy's safe_types data (a dot component, or a basename that is neither a safe name nor has a safe extension)."""
    cr = REG["confinement"]["credentials"]
    full = os.path.realpath(os.path.join(wd, rel))
    inside = full == wd or full.startswith(wd + os.sep)
    names = [os.path.relpath(full, wd) if inside else full]
    st_ = cr["safe_types"]
    for n in {os.path.normpath(os.path.join(wd, rel)), full}:
        if os.path.isfile(full):
            v = os.path.relpath(n, wd) if (n == wd or n.startswith(wd + os.sep)) else n
            comps = [x for x in v.split(os.sep) if x]
            b = comps[-1].lower()
            if any(x.startswith(".") for x in comps) or not (b in st_["safe_names"] or ("." in b and b.rsplit(".", 1)[1] in st_["safe_extensions"])):
                return True
    if os.path.isfile(full):
        st = os.stat(full)
        for dp, _, fs in os.walk(wd):
            names += [os.path.relpath(os.path.join(dp, x), wd) for x in fs if os.lstat(os.path.join(dp, x))[1:3] == (st.st_ino, st.st_dev)]
        with open(full, "rb") as f:
            text = f.read().decode("latin-1")
        if any(__import__("re").search(x, text) for x in cr["content_patterns"]):
            return True
    return any(__import__("re").search(x, n.replace(os.sep, "/")) for n in names for x in cr["path_patterns"])


def oracle_expect(tool, args, wd):
    """-> None (the gate must park gate_error) or (capability set, bindable or None). Never calls analyze/confine/classify."""
    import re
    if not isinstance(args, dict):
        return None
    t = REG["tools"].get(REG["aliases"].get(tool, tool))
    if t is None:
        return frozenset({pol.NO_CAPABILITY}), None
    if "arg_keys" in t and set(args) - set(t["arg_keys"]):
        return None
    if t.get("unbounded"):
        shell = REG["aliases"].get(tool, tool) == "shell"          # binding applies to raw shell only; other unbounded classes just escalate
        return frozenset(ALL), (SHELL_BINDABLE.get(args.get("command"), False) if shell else None)
    if "argv_rules" in t:
        return None   # B13 S1: the bounded shell needs {profile, argv|target}; none of this generator's argument sets is well formed, so the gate parks (tests/test_bsh.py covers it)
    caps = set(t["capabilities"])
    for a in (t.get("url_rules") or {}).get("args", ()):       # D-161: only the absent case is generated (URL forms: tests/test_gate_d161.py)
        if a in args:
            raise AssertionError("the generator has no url argument; extend the oracle before adding one")
        caps |= set(t["url_rules"]["capabilities"])
    for r in t.get("arg_rules", ()):
        for a in r["args"]:
            if a in args:
                if not isinstance(args[a], str):
                    return None
                if re.search(r["pattern"], args[a]):
                    caps |= set(r["capabilities"])
    cf, c = t.get("confine"), REG["confinement"]
    if not cf:
        return frozenset(caps), None
    given = [args[a] for a in cf["args"] if a in args]
    if any(not isinstance(p, str) or not p or p.startswith("~") for p in given) or (not given and cf["op"] in ("read", "write")):
        return None
    for p in given or ["."]:
        full = os.path.realpath(os.path.join(wd, p))
        inside = full == wd or full.startswith(wd + os.sep)
        if not inside:
            caps.add(c["outside_capability"][cf["op"]])
        rel = os.path.relpath(full, wd)
        linked = os.path.isfile(full) and os.stat(full).st_nlink > 1
        if cf["op"] == "write" and (linked or inside and any(re.search(e["match"], rel) for e in c["protected"] if e["root"] == "workdir")):
            caps.add(c["protected_capability"])          # a write to another name of any inode is a protected-resource edit
        if cf["op"] == "read" and (_oracle_cred(wd, p) or linked):
            caps.add(c["credentials_capability"])        # a read of an inode that has another name may read a credential
        if cf["op"] == "write" and any(re.search(x, rel if inside else full) for x in c["credentials"]["path_patterns"]):
            caps.add(c["credentials_capability"])        # a write is checked by name (its content is replaced, not read)
        if cf["op"] == "search":
            # B0G #1 b) + B0H #1 policy change: a sensitive MEMBER (type, path pattern, second link, content) is excluded from a search
            # (bound `excludes`, refused by search_admits), never a reason to ask; only a sensitive EXPLICIT target asks: a file that is
            # sensitive, or a directory with a dot component or a path-pattern hit relative to the workdir (the workdir itself has none)
            if not os.path.isdir(full):
                if _oracle_cred(wd, p) or (os.path.isfile(full) and os.stat(full).st_nlink > 1):
                    caps.add(c["credentials_capability"])
            elif inside and rel != "." and (any(x.startswith(".") for x in rel.split(os.sep))
                                            or any(re.search(x, rel.replace(os.sep, "/")) for x in c["credentials"]["path_patterns"])):
                caps.add(c["credentials_capability"])
    return frozenset(caps), None


def _oracle_reusable(tool, args, caps, wd):
    """B0G #1 a): a CONSUMED approval is honoured again for a read of an existing regular file whose capability set is non-outward with
    `credentials` as the only stop-list capability (the fingerprint binds the content)."""
    t = REG["tools"].get(REG["aliases"].get(tool, tool)) or {}
    if (t.get("confine") or {}).get("op") != "read":
        return False
    given = [args[a] for a in t["confine"]["args"] if a in args]
    if not given or not all(os.path.isfile(os.path.realpath(os.path.join(wd, x))) for x in given):
        return False
    deny = {x for x in caps if pol.capability(REG, x)["deny_class"]}
    return deny == {REG["confinement"]["credentials_capability"]} and not any(pol.capability(REG, x)["outward"] for x in caps)


class Decide(unittest.TestCase):
    def test_allow_deny_and_park(self):
        w = call("Write", {"file_path": "docs/a.md"})
        self.assertEqual(decide(w, {"write_workdir"})["reason_code"], "within_policy")
        self.assertEqual(decide(w, {"read_workdir"})["reason_code"], "outside_grant")
        self.assertEqual(decide(call("mcp__x__y"), ALL)["reason_code"], "no_capability")
        d = decide(call("Bash", {"command": "ls"}), ALL)
        self.assertEqual((d["outcome"], d["rule_id"], d["reason_code"]), ("park", "deny.unbounded", "rule.irreversible"))
        self.assertEqual(decide(call("Bash", {"command": "ls"}), {"read_workdir"})["reason_code"], "outside_grant")   # grant first (D1)

    def test_grants_never_clear_the_stop_list(self):
        for c in FIRING.values():
            self.assertTrue(decide(call(c["tool"], c["args"]), ALL | {"anything"})["escalate"])

    def test_exception_parks_fail_closed(self):
        for args in ((None, set(), REG, {}, CTX), (call("Read", {"file_path": "a"}), set(), None, {}, CTX),
                     (call("Read", {"file_path": "a"}), None, REG, {}, CTX), (call("payment_charge"), ALL, REG, None, CTX),
                     (call("Write", {"file_path": 7}), {"write_workdir"}, REG, {}, CTX), (call("Read", goal=""), set(), REG, {}, CTX),
                     ({"goal_id": "g-1", "tool": "Read", "args": "x"}, set(), REG, {}, CTX),
                     (call("Read", {"file_path": "a"}), ALL, REG, {}, None),                               # no trusted context
                     (call("Read", {"file_path": "a"}), ALL, REG, {}, dict(CTX, workdir="rel")),          # relative workdir
                     (call("Read", {"file_path": "a"}), ALL, REG, {}, dict(CTX, roots={})),               # a root missing
                     (call("Read", {}), ALL, REG, {}, CTX),                                               # path argument missing
                     (call("Read", {"file_path": "a\0b"}), ALL, REG, {}, CTX)):
            d = gate.decide(*args)
            self.assertEqual((d["outcome"], d["reason_code"], d["escalate"]), ("park", "gate_error", False), args)

    def test_open_gate_blocks_same_fingerprint_for_every_role(self):
        with tempfile.TemporaryDirectory() as td:
            st = {}
            c = call("payment_charge", {"amount": 5}, role="writer")
            d1 = run_gate(c, td, state=st)[0]
            self.assertTrue(d1["escalate"])
            for role in ("researcher", "composed-child", "writer"):
                d = run_gate(dict(c, role=role), td, step="s2", state=st, now="2026-01-01T00:01:00Z")[0]
                self.assertEqual((d["outcome"], d["reason_code"], d["escalate"]), ("park", "gate_open", False), role)   # parked, never re-asked
            other = decide(call("payment_charge", {"amount": 6}), ALL, state=st)
            self.assertEqual(other["reason_code"], "rule.real_money")                                                 # new fingerprint, new question
            self.assertEqual(decide(call("payment_charge", {"amount": 5}, goal="g-002"), ALL, state=st)["reason_code"], "rule.real_money")

    def test_only_an_explicit_specific_answer_clears(self):
        c = call("payment_charge", {"amount": 5})
        key = ("g-001", pol.fingerprint(c, REG, CTX))
        cs = sorted(pol.analyze(c, REG, CTX)[0])
        for ans in ("keep going", "yes", None, "APPROVE", True):
            self.assertEqual(decide(c, ALL, state={key: {"status": "answered", "answer": ans, "capabilities": cs}})["reason_code"], "gate_open", ans)
        self.assertEqual(decide(c, ALL, state={key: {"status": "answered", "answer": "approve", "capabilities": cs}})["reason_code"],
                         "human_approved")
        self.assertEqual(decide(c, ALL, state={key: {"status": "answered", "answer": "reject", "capabilities": cs}})["reason_code"],
                         "human_rejected")

    def test_property_every_decision_has_a_mapped_reason_a_valid_record_and_the_expected_branch(self):
        """State keys are the CURRENT action's (goal, fingerprint), so the open/approved/rejected/consumed branches are really exercised;
        every branch outcome is asserted against an INDEPENDENT expectation (finding 12; B0D D5): capabilities and bindability come from
        oracle_expect(), built from the policy data and filesystem facts, never from production analyze()/confine()/classify(). The
        workdir holds a public file, a `.netrc` and a hardlink alias of it (B0D finding 3)."""
        wd = tempfile.mkdtemp(dir=_TMP)
        with open(os.path.join(wd, "a.md"), "w") as f:
            f.write("public notes\n")
        with open(os.path.join(wd, ".netrc"), "w") as f:
            f.write("machine example.invalid login sample password sample-pass-value\n")
        os.link(os.path.join(wd, ".netrc"), os.path.join(wd, "report.txt"))
        ctx = dict(CTX, workdir=wd)
        rnd = random.Random(20261208)
        tools = list(REG["tools"]) + list(REG["aliases"]) + ["mcp__a__b", "", "Shell"]
        argv = [{}, {"file_path": "a.md"}, {"file_path": "../x"}, {"file_path": ".env"}, {"file_path": "policy/p.json"}, {"command": "ls"},
                {"command": "ls; rm x"}, {"file_path": 3}, {"file_path": None}, {"path": "."}, {"file_path": "report.txt"},
                {"path": "report.txt"}, {"command": "awk -frelease.awk"}]
        grants = [set(), {"read_workdir"}, {"write_workdir", "read_workdir"}, ALL]
        entries = [None, {"status": "open"}, {"status": "answered", "answer": "approve"}, {"status": "answered", "answer": "reject"},
                   {"status": "answered", "answer": "keep going"}, {"status": "consumed", "execution_id": "esc-x1", "receipt": None}]
        n, seen = 0, set()
        for tool, args, g, entry in itertools.product(tools, argv, grants, entries):
            c = call(tool, args, role=rnd.choice(["a", "b", None]))
            exp = oracle_expect(tool, args, wd)
            try:
                fp = pol.fingerprint(c, REG, ctx)          # the state KEY only; the expected classification is exp
            except Exception:  # noqa: BLE001
                fp = None
            st = {} if entry is None or fp is None else {("g-001", fp): dict(entry)}
            if st and exp is not None and entry["status"] in ("answered", "consumed"):
                st[("g-001", fp)]["capabilities"] = sorted(exp[0])   # as stored when asked (B0F F3); mismatch cases: test_b0f_review
            d = gate.decide(c, g, REG, st, ctx)
            if exp is None:
                want = "gate_error"
            else:
                caps, bindable = exp
                if pol.NO_CAPABILITY in caps:
                    want = "no_capability"
                elif caps - set(g):
                    want = "outside_grant"
                elif bindable is False:                     # raw shell no declared profile binds (B0C E2, B0D D0)
                    want = "unbindable_action"
                elif not any(pol.capability(REG, x)["deny_class"] for x in caps):
                    want = "within_policy"
                elif entry is None:
                    want = "rule"
                elif entry["status"] == "consumed":            # B0G #1 a): a read-only consumed approval is reusable for identical bytes
                    want = "human_approved" if _oracle_reusable(tool, args, caps, wd) else "rule"
                else:
                    want = {"approve": "human_approved", "reject": "human_rejected"}.get(entry.get("answer"), "gate_open")
                if want not in ("gate_error",):
                    self.assertEqual(set(d["capabilities"]), set(caps), (c, d))
            self.assertEqual(d["reason_code"] if want != "rule" else ("rule" if d["condition"] == "rule_hit" else d["reason_code"]), want,
                             (c, g, entry, d))
            seen.add(want)
            self.assertIn(d["reason_code"], codes.ALL_REASON_CODES)
            self.assertEqual(d["outcome"], codes.OUTCOME_OF[d["reason_code"]], d)
            self.assertEqual(d["escalate"], d["condition"] is not None)
            d2 = dict(d, execution_id="esc-x1") if d["reason_code"] == "human_approved" else d
            rec = gate.escalation_record(d2, goal_id="g-001", item_id="g-001/s1", escalation_id="esc-x1", now="2026-01-01T00:00:00Z",
                                         action_evidence_id="ev-0123456789abcdef")    # H1: the stored descriptor's id (pure builder here)
            self.assertEqual(ac.escalation_errors(rec, REG), [], (c, d, rec))
            n += 1
        self.assertGreater(n, 2000)
        self.assertEqual(seen, {"gate_error", "no_capability", "outside_grant", "within_policy", "rule", "human_approved", "human_rejected",
                                "gate_open", "unbindable_action"})

    def test_competing_stop_list_classes_through_the_gate(self):
        """Precedence when several stop-list classes fire for ONE call, through gate() (not only the pick_condition helper): unbounded first,
        then RULE_CLASSES order. Group B/C conditions are not evaluated by decide() yet (B7): their precedence is helper-only coverage."""
        cases = [(call("Write", {"file_path": "policy/.env"}), "deny.credentials", "rule.credentials"),       # credentials + permission_edit
                 (call("Write", {"file_path": "../policy/secret.txt"}), "deny.credentials", "rule.credentials"),
                 (call("Write", {"file_path": ".github/workflows/ci.yml"}), "deny.permission_edit", "rule.permission_edit"),
                 (call("Write", {"file_path": "../x/ci.yml"}), "deny.write_outside_workdir", "rule.irreversible"),
                 (call("Bash", {"command": "cat .env"}), "deny.unbounded", "rule.irreversible")]                 # unbounded beats credentials
        with tempfile.TemporaryDirectory() as td:
            for i, (c, rule, code) in enumerate(cases):
                d, esc, lr = run_gate(c, td, step="s%d" % i)
                self.assertEqual((d["rule_id"], d["reason_code"], esc["rule_id"], lr["chosen"]), (rule, code, rule, "park"), c)

    def test_log_write_failure_parks(self):
        with tempfile.TemporaryDirectory() as td:
            blocker = os.path.join(td, "file")
            open(blocker, "w").close()
            from core import decision_log as dl
            d, rec, logrec = gate.gate(call("Write", {"file_path": "a.md"}), step_id="s1", grants={"write_workdir"}, registry=REG, state={},
                                       log_dir=os.path.join(blocker, "sub"), anchor=dl.FileAnchor(os.path.join(td, "cp")), ctx=CTX,
                                       now="2026-01-01T00:00:00Z", evidence=store(td))
            self.assertEqual((d["outcome"], d["reason_code"]), ("park", "gate_error"))
            self.assertIsNone(logrec)
            st = {}
            d = gate.gate(call("payment_charge"), step_id="s1", grants=ALL, registry=REG, state=st, log_dir=os.path.join(td, "log"),
                          anchor=None, ctx=CTX, now="2026-01-01T00:00:00Z", evidence=store(td))[0]
            self.assertEqual((d["reason_code"], st), ("gate_error", {}))                                    # no checkpoint -> nothing runs


class Conditions(unittest.TestCase):
    def test_precedence_helper_is_one_fixed_order(self):
        """Helper-only: pick_condition() over every permutation. The gate does not evaluate Group B/C conditions yet (B7); the gate-level
        precedence test is Decide.test_competing_stop_list_classes_through_the_gate."""
        for k in range(1, len(codes.CONDITIONS) + 1):
            for combo in itertools.permutations(codes.CONDITIONS, k):
                self.assertEqual(codes.pick_condition(combo), min(combo, key=codes.CONDITIONS.index))
        self.assertIsNone(codes.pick_condition([]))
        with self.assertRaises(ValueError):
            codes.pick_condition(["novel_risk"])

    def test_research_exhausted_needs_two_distinct_empty_strategies(self):
        A = {"strategy": "repo_search", "new_evidence_ids": []}
        B = {"strategy": "docs_fetch", "new_evidence_ids": []}
        ex = lambda att, **kw: codes.research_exhausted(att, "design_doc", {"ev-1": "design_doc", "ev-2": "source_code"}.get, **kw)  # noqa: E731
        self.assertFalse(ex([]))
        self.assertFalse(ex([A]))
        self.assertFalse(ex([A, dict(A)]))                         # a retry of the same strategy is not new research
        self.assertFalse(ex([A, dict(B, new_evidence_ids=["ev-1"])]))
        self.assertTrue(ex([A, dict(B, new_evidence_ids=["ev-2"])]))         # wrong kind does not reset
        self.assertTrue(ex([A, dict(B, new_evidence_ids=["ev-1"])], known_ids=["ev-1"]))   # already known (insufficient) evidence does not
        self.assertTrue(ex([A, B]))
        with self.assertRaises(ValueError):
            codes.research_exhausted([A, B], "", None)

    def test_reason_codes_are_one_dict(self):
        flat = [c for cs in codes.CONDITION_CODES.values() for c in cs] + list(codes.NON_ESCALATION_CODES)
        self.assertEqual(len(flat), len(set(flat)))
        self.assertEqual(set(flat), set(codes.ALL_REASON_CODES))
        self.assertEqual(set(codes.OUTCOME_OF), set(codes.ALL_REASON_CODES))
        self.assertEqual(tuple(codes.CONDITION_CODES), codes.CONDITIONS)


if __name__ == "__main__":
    unittest.main()
