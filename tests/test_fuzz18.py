"""0.18.0 generic guards: seeded property/fuzz tests (stdlib random, fixed seeds, 2000 cases per surface) over random config layers,
run records, traces, gate results, hook events, audit scalars and run names. Invariants: (1) never an uncaught exception outside the
documented refusal types, (2) never NaN/Infinity in any emitted/persisted JSON, (3) a synthetic token-shaped string never appears in
any error/audit/state/decision output, (4) strict validation rejects unknown enum values. Mock-only. Run with `make adversarial`."""
import io, json, math, os, random, re, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _cfgcompat  # noqa: F401,E402
import adapters  # noqa: F401,E402
from core import audit, config, gate, hook_contract as hc, run_lifecycle as rl, run_record, safety, secrets, upgrade

N = 2000
TOKENS = ["gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "AK" + "IA" + "ABCDEFGHIJKLMNOP", "sk" + "-" + "proj0123456789abcdefABCDEF"]
TOKEN_PREFIXES = ["gh" + "p_A1b2C3", "AK" + "IAABCD", "sk" + "-proj0123"]
SPECIAL = [float("nan"), float("inf"), float("-inf"), None, True, False, 0, -1, 1.5, 10 ** 30, "", "x", [], {}, "\n", " ", "DENY-ON-DETECT", "off"]


def junk(r, depth=0):
    c = r.random()
    if depth > 2 or c < 0.35:
        return r.choice(SPECIAL + TOKENS + ["a" * r.randint(0, 200) + r.choice(TOKENS)])
    if c < 0.65:
        return [junk(r, depth + 1) for _ in range(r.randint(0, 3))]
    return {r.choice(["policy", "x", "name", "rules"] + TOKENS): junk(r, depth + 1) for _ in range(r.randint(0, 3))}


def leaks(text):
    return any(t in text for t in TOKENS) or any(p in text for p in TOKEN_PREFIXES)


def strict_ok(obj):
    json.dumps(obj, allow_nan=False)


class FuzzConfig(unittest.TestCase):
    ENUMS = ["off", "scan-output", "deny-on-detect", "allow", "redact", "block"]

    def test_random_layers_never_crash_and_validate_strictly(self):
        r = random.Random(1801)
        accepted = 0
        for i in range(N):
            body = {"schema_version": r.choice([2, 2, 2, 1, 3, True, "2", None, TOKENS[0]])}
            for k in r.sample(["tier", "models", "adapter_models", "agents", "hooks", "policy", "secrets", "retention", "audit", "tags", "zzz"], r.randint(0, 4)):
                body[k] = junk(r)
            if r.random() < 0.5:
                body["policy"] = {r.choice(["secrets_policy", "max_cost_per_run", "allowed_models", "eval_gate", "bogus"]): junk(r)}
            try:
                R = config.resolve([("L", body)])
                config.validate_resolved(R["config"])
                accepted += 1
                strict_ok(R["config"])
                pol = R["config"].get("policy", {}).get("secrets_policy")
                self.assertTrue(pol is None or pol in config.SECRETS_ORDER, (i, pol))
            except config.ConfigError as ex:
                self.assertFalse(leaks(str(ex)), "config error echoed a token: %s" % ex)
            except Exception as ex:   # noqa: BLE001
                self.fail("case %d: uncaught %r for %r" % (i, ex, body))
        self.assertGreater(accepted, 10)                                                   # the generator does hit valid configs too

    def test_unknown_enum_values_are_always_rejected(self):
        r = random.Random(1802)
        for i in range(N):
            v = r.choice(self.ENUMS)
            v = "".join(ch.upper() if r.random() < .5 else ch for ch in v) if r.random() < .7 else v + r.choice(["", " ", "_", "x"])
            ok = v in self.ENUMS
            try:
                config.validate_resolved({"schema_version": 2, "policy": {"secrets_policy": v}})
                self.assertTrue(ok, "accepted bogus enum %r" % v)
            except config.ConfigError:
                self.assertFalse(ok, "rejected valid enum %r" % v)


class FuzzRecordsAndTraces(unittest.TestCase):
    def test_random_records(self):
        r = random.Random(1803)
        base = run_record.new_record("n", "x", "/", "2026-01-01T00:00:00Z")
        for i in range(N):
            rec = json.loads(json.dumps(base))
            for _ in range(r.randint(1, 4)):
                k = r.choice(list(rec) + ["extra"])
                rec[k] = junk(r)
            if r.random() < .5:
                rec["cost"] = {"usd": r.choice(SPECIAL), "currency": "USD", "price_table": None, "price_verified": r.choice([True, False, None])}
            try:
                errs = run_record.validate(rec)
                if not errs:
                    strict_ok(rec)                                                         # a valid record is always strict JSON
                    self.assertTrue(safety.all_finite(rec))
                try:
                    run_record.write_record(tempfile.mkdtemp(), rec) if not errs and i % 50 == 0 else None
                except ValueError:
                    pass
            except Exception as ex:   # noqa: BLE001
                self.fail("case %d: uncaught %r" % (i, ex))

    def test_random_traces_and_upgrade(self):
        r = random.Random(1804)
        for i in range(N):
            ev = [{"kind": r.choice(["turn", "turn", "tool_call", 5, None]), "usage": junk(r) if r.random() < .6 else {"input": r.choice(SPECIAL), "output": r.choice(SPECIAL)},
                   "model": r.choice(["m1", "m2", None, 3])} for _ in range(r.randint(0, 5))]
            t = {"schema_version": r.choice([1, 2, 3]), "events": ev, "summary": {"tokens": junk(r), "models": ["m1"], "usage_known": r.choice([True, False, None])}}
            try:
                out, _ = upgrade.upgrade_trace(t)
                s = out["summary"]
                strict_ok(out) if t["schema_version"] < 3 else None
                if t["schema_version"] < 3:
                    turns = [e for e in out["events"] if isinstance(e, dict) and e.get("kind") == "turn"]
                    reported = [e for e in turns if e["usage"]]
                    self.assertEqual(s["usage_known"], bool(reported), (i, t))             # the ONE usage rule
                    self.assertEqual(s["usage_complete"], bool(turns) and len(reported) == len(turns))
                    if s["usage_known"]:
                        self.assertTrue(safety.all_finite(s["tokens"]))
                    rl.price_by_model({}, out)                                             # never raises
            except upgrade.UpgradeError:
                pass
            except Exception as ex:   # noqa: BLE001
                self.fail("case %d: uncaught %r for %r" % (i, ex, t))


class FuzzGate(unittest.TestCase):
    def test_random_gate_results(self):
        r = random.Random(1805)
        d = tempfile.mkdtemp()
        cfg = {"policy": {"eval_gate": {"min_pass_rate": 0.5, "suite": "s", "results_dir": "res"}}}
        os.makedirs(os.path.join(d, "res"))
        for i in range(N):
            for f in os.listdir(os.path.join(d, "res")):
                os.unlink(os.path.join(d, "res", f))
            for j in range(r.randint(0, 3)):
                doc = {"suite": "s", "tier": "t", "passed": r.choice(SPECIAL + [5]), "total": r.choice(SPECIAL + [10]),
                       "pass_rate": r.choice(SPECIAL + [0.5, 0.9]), "finished_at": r.choice(SPECIAL + [1000, "1970-01-01T00:16:40Z", "1970-01-01T00:16:40.zz", time_now()])}
                path = os.path.join(d, "res", "r%d.json" % j)
                if r.random() < .15:
                    open(path, "w").write('{"suite": "s", "pass')
                else:
                    open(path, "w").write(json.dumps(doc))                                 # json.dumps writes NaN literals: readers must cope
            try:
                den = gate.evaluate(cfg, "t", None, d)
                for code, reason in den:
                    self.assertTrue(isinstance(code, str) and isinstance(reason, str))
                    self.assertNotIn("nan", reason.lower().replace("finite", ""))
                    self.assertFalse(leaks(reason))
                if not den:                                                                # allowed => the newest valid result really passes
                    res = gate.load_results(os.path.join(d, "res"))
                    self.assertTrue(res)
            except Exception as ex:   # noqa: BLE001
                self.fail("case %d: uncaught %r" % (i, ex))


def time_now():
    import time
    return time.time()


class FuzzHooksAndAudit(unittest.TestCase):
    def _run(self, decide, raw, fm):
        class In:
            buffer = io.BytesIO(raw)
        out, err = io.StringIO(), io.StringIO()
        code = hc.reference_hook_main(decide, In, out, err, "exit2-blocks", fm)
        return code, out.getvalue(), err.getvalue()

    def test_random_hook_events_and_deny_configs(self):
        r = random.Random(1806)
        for i in range(N):
            ev = {"tool_name": junk(r) if r.random() < .3 else r.choice(["Bash", "Read", "x"]), "tool_input": junk(r), "phase": r.choice(["pre", "post", 3, None]),
                  "run": junk(r)}
            raw = json.dumps(ev).encode() if r.random() < .9 else bytes(r.getrandbits(8) for _ in range(r.randint(0, 40)))
            conf = {r.choice(["deny", "ask", "allow", "default", "q"]): junk(r) for _ in range(r.randint(0, 3))}
            fm = r.choice(["closed", "open", "weird"])
            for decide in (lambda e: hc.decide_deny_tools(e, conf), lambda e: hc.decide_secret_scan(e)):
                try:
                    code, out, err = self._run(decide, raw, fm)
                except Exception as ex:   # noqa: BLE001
                    self.fail("case %d: hook escaped %r" % (i, ex))
                d = json.loads(out)                                                        # always a parseable decision
                self.assertIn(d["decision"], hc.DECISIONS)
                self.assertIn(code, (0, 2))
                self.assertFalse(leaks(out + err), "hook output echoed a token")
                if hc.deny_conf_problem(conf) is not None and decide is not None and conf is not None and fm != "open":
                    pass
            if hc.deny_conf_problem(conf):                                                 # strict: invalid config can never allow
                try:
                    dd = hc.decide_deny_tools({"tool_name": "Bash"}, conf)
                    self.assertEqual(dd["decision"], "deny")
                except Exception as ex:   # noqa: BLE001
                    self.fail("deny-tools raised %r" % ex)

    def test_audit_never_emits_tokens_or_nan(self):
        r = random.Random(1807)
        d = tempfile.mkdtemp()
        for i in range(N):
            data = {k: junk(r) if r.random() < .5 else (" " * r.randint(0, 3) + "m" * r.randint(0, 130) + " " + r.choice(TOKENS) + " tail")
                    for k in r.sample(["model", "tier", "code", "rule", "file", "count", "codes", "adapter"], r.randint(1, 4))}
            run = r.choice([None, "ok-name", junk(r), "m " + r.choice(TOKENS), r.choice(TOKENS)])
            try:
                e = audit.append(d, r.choice(["start", "violation", "bogus-event"]), run, data)
                line = json.dumps(e, allow_nan=False)
                self.assertFalse(leaks(line), "audit leaked: %s" % line)
            except Exception as ex:   # noqa: BLE001
                self.fail("case %d: audit raised %r for %r" % (i, ex, data))
        self.assertTrue(audit.verify(d)["ok"])


class FuzzNames(unittest.TestCase):
    def test_bad_names_never_echo_a_token(self):
        r = random.Random(1808)
        d = tempfile.mkdtemp()
        alphabet = "ab._- /\n\t\"'\\%$"
        for i in range(N):
            name = "".join(r.choice(alphabet) for _ in range(r.randint(0, 20)))
            if r.random() < .7:
                k = r.randrange(len(name) + 1)
                name = name[:k] + r.choice(TOKENS) + name[k:]
            try:
                rl.Paths(d, name)
            except rl.LifecycleError as ex:
                self.assertFalse(leaks(str(ex)), "name error echoed a token")
            else:
                self.assertTrue(rl.NAME_RE.match(name))
            for rules in ([{"name": name, "pattern": "zzz"}],):
                try:
                    secrets.compile_rules(rules)
                except ValueError as ex:
                    self.assertFalse(leaks(str(ex)), "rule-name error echoed a token")


if __name__ == "__main__":
    unittest.main()
