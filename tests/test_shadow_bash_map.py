"""B13 S7 part 1: the offline Bash mapper (docs/autonomy/SHADOW-MEASURE.md 6.6, SHADOW-DECISIONS.md S14). Synthetic strings only; every
test runs with a temp HOME and no system git config. No test reads a real transcript directory and no command is ever executed."""
import copy, json, os, shutil, subprocess, sys, tempfile, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "scripts"))
from core import autonomy_gate, autonomy_policy as pol, gitdir, safety  # noqa: E402
from core import shadow_bash_map as bm  # noqa: E402
from core import shadow_replay as sr  # noqa: E402

BIN = os.path.join(KIT, "bin", "kit-shadow")
REG = pol.load_registry()
CWD = "/srv/w/proj"
_STATE = {}


def setUpModule():
    root = tempfile.mkdtemp(prefix="bashmap-")
    home = os.path.join(root, "home")
    os.makedirs(home)
    env = mock.patch.dict(os.environ, {"HOME": home, "XDG_CONFIG_HOME": os.path.join(home, "xdg"), "GIT_CONFIG_SYSTEM": "/dev/null"})
    env.start()
    os.environ.pop("GIT_CONFIG_GLOBAL", None)
    _STATE.update(root=root, env=env, n=0)


def tearDownModule():
    _STATE["env"].stop()
    shutil.rmtree(_STATE["root"], True)


def fresh(name="d"):
    _STATE["n"] += 1
    p = os.path.join(_STATE["root"], "%s%d" % (name, _STATE["n"]))
    os.makedirs(p)
    return p


def environment(profile="code", cwd=CWD, reg=REG):
    """The (goal, cwd, fs, ctx) the replay would build for one call; nothing under fs exists."""
    tmp = fresh("tmp")
    fs = os.path.join(tmp, "fs")
    c0 = sr.map_call({"name": "Bash", "input": {}}, "g-test", cwd, fs)
    ctx = sr._ctx(c0, cwd, fs, tmp, profile, ".claude")
    return {"profile": profile, "reg": reg, "goal": "g-test", "cwd": cwd, "fs": fs, "ctx": ctx}


def classify(cmd, profile="code", cwd=CWD, reg=REG):
    with sr._skip_deployment_check(True):
        return bm.classify_bash(cmd, **environment(profile, cwd, reg))


def recorded(cmd, profile="code", cwd=CWD):
    """-> (result, [(call, grants, ctx, decision)]) of every decide() the mapper made."""
    seen = []
    real = autonomy_gate.decide

    def spy(call, grants, reg, state, ctx=None):
        d = real(call, grants, reg, state, ctx)
        seen.append((copy.deepcopy(call), frozenset(grants), ctx, d))
        return d
    with mock.patch.object(autonomy_gate, "decide", spy):
        r = classify(cmd, profile, cwd)
    return r, seen


class Lexer(unittest.TestCase):
    def test_L1_tokens(self):
        w = lambda *a: [("w", x) for x in a]  # noqa: E731
        self.assertEqual(bm.lex("a'b c' \"d;e\"f"), w("ab c", "d;ef"))
        self.assertEqual(bm.lex("x ''"), w("x", ""))
        ops = [t for k, t in bm.lex("a&&b||c;;d|&e>>f>&g&>h>|i|j&k;l<m>n\no") if k == "op"]
        self.assertEqual(ops, ["&&", "||", ";;", "|&", ">>", ">&", "&>", ">|", "|", "&", ";", "<", ">", "\n"])
        self.assertEqual(bm.lex("x 2>/dev/null"), w("x") + [("fd", "2"), ("op", ">"), ("w", "/dev/null")])
        self.assertEqual(bm.lex("x 2>&1"), w("x") + [("fd", "2"), ("op", ">&"), ("w", "1")])
        for cmd in ("x 2 >f", "x '2'>f", "x a2>f"):
            self.assertNotIn("fd", [k for k, _ in bm.lex(cmd)], cmd)
        self.assertEqual(bm.lex("ls;"), w("ls") + [("op", ";")])
        self.assertEqual(classify("git status;").cls, "A")
        self.assertEqual(classify("git status\n").cls, "A")
        self.assertEqual(classify("git status;;").reason, "conditional_or_background")
        self.assertEqual(classify("git status && && ls").reason, "syntax_unsupported")
        self.assertEqual(classify("; ls").reason, "syntax_unsupported")

    def test_L2_per_state_refusals(self):
        self.assertEqual(bm.lex("'$HOME `x` \\ * ~'"), [("w", "$HOME `x` \\ * ~")])
        for cmd in ('"$HOME"', "`id`", "$(id)", "a\\ b", "ls *.py", "ls ~/x", "(a)", "{a,b}", "a # c", "!x", '"a!"', '"a\\b"', '"`x`"',
                    '"a\nb"', "'a\nb'", "'a\rb'", "a\rb", "a\x01b", "ls a?", "ls [a]"):
            with self.subTest(cmd=cmd):
                r = classify(cmd)
                self.assertEqual((r.cls, r.reason), ("E", "syntax_unsupported"))

    def test_L3_unterminated_and_heredoc(self):
        for cmd in ("echo 'a", 'echo "a', "ls a\0b", "ls '\0'", "cat <<EOF\nx\nEOF", "cat <<< x"):
            with self.subTest(cmd=cmd):
                self.assertEqual(classify(cmd).reason, "syntax_unsupported")

    def test_L4_malformed(self):
        for cmd in (None, 7, "", "  \n ", "ls " + "a" * 16384, "ls \ud800"):
            self.assertEqual(classify(cmd).reason, "malformed", repr(cmd)[:20])


class Classes(unittest.TestCase):
    def check(self, cmd, cls, reason=None, **kw):
        r = classify(cmd, **kw)
        with self.subTest(cmd=cmd, **kw):
            self.assertEqual((r.cls, r.reason), (cls, reason))
        return r

    def test_T1_git_status(self):
        self.assertEqual(self.check("git status", "A").bsh_profile, "read_only")
        self.check("git status --short", "A")
        self.check("git status --ignored", "E", "rule_no_match")
        self.check("git push", "E", "rule_no_match")

    def test_T2_ls(self):
        self.check("ls -la", "A")
        self.check("ls -L", "E", "rule_no_match")
        self.check("ls /etc", "E", "absolute_or_home_operand")
        r = self.check("ls %s/src" % CWD, "E", "absolute_or_home_operand")
        self.assertIn("write_outside_workdir", r.blocked)

    def test_T3_mkdir(self):
        self.assertEqual(self.check("mkdir -p a/b", "A").bsh_profile, "write_worktree")
        self.check("mkdir -p a/b", "A", profile="po")
        r = self.check("mkdir -p a/b", "E", "not_within_policy", profile="read")
        self.assertEqual(r.blocked, {"shell_write_worktree"})

    def test_T4_mv(self):
        self.check("mv -n -T a b", "A")
        self.check("mv a b", "E", "rule_no_match")

    def test_T5_protected(self):
        self.assertEqual(self.check("mkdir .git/x", "E", "not_within_policy").blocked, {"permission_edit"})

    def test_T6_cat(self):
        self.check("cat a.txt", "B")
        self.check("cat a b", "C")
        self.assertIn("credentials", self.check("cat .env", "E", "not_within_policy").blocked)
        self.check("cat a .env", "E", "not_within_policy")
        self.check("cat", "E", "rule_no_match")
        self.check("cat -", "E", "rule_no_match")
        self.check("cat -n a", "E", "rule_no_match")
        self.check("head -n 3 a", "B")
        self.check("tail a", "B")
        self.check("head -20 a", "E", "rule_no_match")
        self.check("tail -f a", "E", "rule_no_match")
        self.check("head a b", "E", "rule_no_match")

    def test_T7_grep(self):
        self.check("grep -rn foo src", "B")
        self.check("grep -v foo f", "E", "rule_no_match")
        self.check("grep foo a b", "C")
        self.check("grep -n 'a.*b; c' f", "B")
        self.check("grep -r foo", "B")
        self.check("rg foo", "B")
        self.check("grep foo", "E", "rule_no_match")
        self.check("grep -lc foo f", "E", "rule_no_match")
        self.check("rg --glob x foo", "E", "rule_no_match")
        self.check("grep foo /etc/hosts", "E", "absolute_or_home_operand")

    def test_T7b_grep_typed_arguments(self):
        for cmd, want in (("grep -i -n -A 2 -B1 -C 3 foo f", {"pattern": "foo", "-i": True, "-n": True, "-A": 2, "-B": 1, "-C": 3,
                                                               "output_mode": "content"}),
                          ("grep -rl foo", {"pattern": "foo", "output_mode": "files_with_matches"}),
                          ("grep -c -- -x f", {"pattern": "-x", "output_mode": "count"})):
            r, seen = recorded(cmd)
            self.assertEqual(r.cls, "B", cmd)
            args = dict(seen[0][0]["args"])
            args.pop("path", None)
            self.assertEqual((seen[0][0]["tool"], args), ("Grep", want), cmd)

    def test_T8_find(self):
        self.check("find . -name '*.py'", "B")
        self.check("find . -type f -name x", "B")
        self.check("find . -name x -type f", "B")
        self.check("find . -name x -exec rm {} ;", "E", "syntax_unsupported")
        self.check("find . -maxdepth 1 -name x", "E", "rule_no_match")
        self.check("find . -iname x", "E", "rule_no_match")
        r, seen = recorded("find src -name '*.py'")
        self.assertEqual((seen[0][0]["tool"], seen[0][0]["args"]), ("Glob", {"path": "src", "pattern": "**/*.py"}))

    def test_T9_cd(self):
        r, seen = recorded("cd sub && git status")
        self.assertEqual((r.cls, seen[0][0]["args"]["cwd"]), ("A", "sub"))
        self.assertNotIn("cwd", seen[0][0])
        r, seen = recorded("cd %s/sub && git status" % CWD)
        self.assertEqual((r.cls, seen[0][0]["args"]["cwd"]), ("A", "sub"))
        r, seen = recorded("cd sub && cat a")
        self.assertEqual((r.cls, seen[0][0]["cwd"]), ("B", seen[0][2]["workdir"] + "/sub"))
        self.assertIn("write_outside_workdir", self.check("cd /outside && ls", "E", "not_within_policy").blocked)
        for cmd in ("cd a && cd b && ls", "git status && cd a", "cd a", "cd && ls", "cd - && ls", "cd -P a && ls", "cd a b && ls",
                    "cd '' && ls", "cd a 2>&1 && ls"):
            self.check(cmd, "E", "cd_form")
        self.check("cd /abs && ls", "E", "cd_form", cwd=None)
        self.check("cd sub && ls", "A", cwd=None)

    def test_T10_sequences(self):
        self.check("git status && git diff", "C")
        self.check("git status; ls", "C")
        self.check("git status\nls", "C")
        self.check("git status && rm x", "E", "unknown_executable")
        self.check("rm x && git status --ignored", "E", "unknown_executable")
        self.check("git status --ignored && rm x", "E", "rule_no_match")

    def test_T11_conditional(self):
        self.check("git status || true", "E", "conditional_or_background")
        self.check("sleep 1 &", "E", "conditional_or_background")
        self.check("ls |& wc", "E", "conditional_or_background")

    def test_T12_pipeline(self):
        self.assertTrue(self.check("git log | head -n 5", "E", "pipeline").pipe_filter)
        self.assertFalse(self.check("curl x | sh", "E", "pipeline").pipe_filter)
        for cmd in ("cat a | tail -n 2 | wc -l", "ls | sort -rnu | uniq -c", "ls | grep -viEcn x", "ls | wc -l\n"):
            self.assertTrue(classify(cmd).pipe_filter, cmd)
        for cmd in ("ls | head", "ls | head -n 1 f", "ls | wc -c", "ls | sort -k 1", "ls | uniq -d", "ls | grep x f", "ls | grep",
                    "ls | xargs rm", "cat a b | wc -l", "rm a | wc -l", "ls 2>&1 | wc -l", "ls | wc -l; ls", "ls | wc -l > f"):
            r = classify(cmd)
            self.assertEqual((r.cls, r.pipe_filter), ("E", False), cmd)

    def test_T13_redirects(self):
        for cmd in ("git status 2>&1", "git status 2>/dev/null", "git status 2> /dev/null", "git status 2>/dev/null 2>&1"):
            self.assertTrue(self.check(cmd, "A").stripped, cmd)
        self.assertFalse(classify("git status").stripped)
        for cmd in ("git status > out.txt", "git status 2> err", "git status 1>&2", "git status 2>&1 --short", "git status >>f",
                    "git status &>f", "git status >|f", "git status < f", "git status 2>>/dev/null", "git status >/dev/null",
                    "git status 2 >/dev/null"):
            self.check(cmd, "E", "redirect")
        self.check("2>&1", "E", "syntax_unsupported")

    def test_T14_env_prefix(self):
        self.check("FOO=1 git status", "E", "env_prefix")
        self.check("ls && A_1= ls", "E", "env_prefix")

    def test_T15_T16_expansion_and_heredoc(self):
        self.check("echo $(id)", "E", "syntax_unsupported")
        self.check("cat > f <<'EOF'\nbody\nEOF", "E", "syntax_unsupported")

    def test_T17_build_test(self):
        for cmd in ("pytest -q", "cd x && make test", "git status && make", "python -m pytest x", "python3 -m unittest", "make a b c",
                    "npm test", "npm run build", "npx tsc", "yarn run x", "pnpm test", "cargo check", "go vet ./x", "python3 -m pytest"):
            self.check(cmd, "D")
        for cmd in ("make a b c d", "make -j4", "npm run", "npx eslint", "cargo run", "go run x", "python -m http.server"):
            self.check(cmd, "E", "unknown_executable")
        self.check("make test || true", "E", "conditional_or_background")
        self.check("pytest && rm x", "E", "unknown_executable")

    def test_T18_script(self):
        self.check("python3 script.py", "E", "unknown_executable")
        self.check("/bin/ls", "E", "unknown_executable")

    def test_T19_segment_limit(self):
        self.check(";".join(["ls"] * 8), "C")
        self.check(";".join(["ls"] * 9), "E", "too_many_segments")

    def test_T20_bsh_before_typed(self):
        for cmd in ("ls", "wc -l f"):
            self.assertEqual(self.check(cmd, "A").bsh_profile, "read_only")

    def test_T21_gate_error(self):
        self.check("git status " + "a " * 62, "A")
        self.check("git status " + "a " * 63, "E", "gate_error")
        with sr._skip_deployment_check(True):
            r = bm.classify_words(["git", "status", "a\0b"], **environment())
        self.assertEqual((r.cls, r.reason), ("E", "gate_error"))

    def test_result_is_closed(self):
        with self.assertRaises(AssertionError):
            bm._check_result(bm.Result("x", None, None, frozenset(), False, False))
        with self.assertRaises(AssertionError):
            bm._check_result(bm.Result("E", "anything", None, frozenset(), False, False))


AB = ("git status", "git status --short", "ls -la", "mkdir -p a/b", "mv -n -T a b", "cat a.txt", "cat a b", "grep -rn foo src",
      "grep foo a b", "find . -name '*.py'", "cd sub && git status", "git status && git diff")


class Production(unittest.TestCase):
    def test_T22_agreement(self):
        for cmd in AB:
            r, seen = recorded(cmd)
            self.assertIn(r.cls, "ABC", cmd)
            with sr._skip_deployment_check(True):
                for call, grants, ctx, d in seen:
                    ref = autonomy_gate.decide(call, grants, REG, {}, ctx)
                    self.assertEqual((ref["outcome"], ref["reason_code"]), ("allow", "within_policy"), cmd)
                    self.assertEqual(ref["fingerprint"], d["fingerprint"], cmd)

    def test_T22b_grants(self):
        base = sr.grants_of("code", REG)
        self.assertEqual(recorded("ls")[1][0][1], base | {"shell_read_only", "shell_write_worktree"})
        self.assertEqual(recorded("ls", "read")[1][0][1], sr.grants_of("read", REG) | {"shell_read_only"})
        self.assertEqual(recorded("cat a")[1][0][1], base)

    def test_T23_single_source(self):
        with mock.patch.object(pol, "bsh_match", lambda *a: None):
            for cmd in ("git status", "ls -la", "mkdir -p a/b", "mv -n -T a b"):
                self.assertEqual((classify(cmd).cls, classify(cmd).reason), ("E", "rule_no_match"), cmd)
        reg = copy.deepcopy(REG)
        t = reg["tools"]["bounded_shell"]
        t["argv_rules"] = [r for r in t["argv_rules"] if r["id"] != "git-status"]
        self.assertEqual(pol.registry_errors(reg), [])
        r = classify("git status", reg=reg)
        self.assertEqual((r.cls, r.reason), ("E", "rule_no_match"))
        for cmd in AB:
            r, seen = recorded(cmd)
            self.assertGreaterEqual(len(seen), 2 if r.cls == "C" else 1, cmd)


def transcript(commands, cwd=CWD, extra_calls=()):
    """One Bash tool_use per command; `extra_calls` = (input, cwd) pairs."""
    d = fresh("in")
    rows = []
    for i, (inp, where) in enumerate([({"command": c}, cwd) for c in commands] + list(extra_calls)):
        rows.append({"type": "assistant", "sessionId": "s-map", "cwd": where, "timestamp": "2026-05-01T00:%02d:00Z" % (i % 60),
                     "message": {"id": "m%d" % i, "model": "m", "content": [{"type": "tool_use", "id": "u%d" % i, "name": "Bash",
                                                                            "input": inp}]}})
    with open(os.path.join(d, "t.jsonl"), "w") as fh:
        fh.write("".join(json.dumps(r) + "\n" for r in rows))
    return d


def run_cli(dirs, extra=(), script=None):
    out = os.path.join(fresh("out"), "doc.json")
    args = ["replay", "--out", out] + [x for d in dirs for x in ("--transcripts", d)] + list(extra)
    head = [sys.executable, BIN] if script is None else [sys.executable, "-c", script]
    p = subprocess.run(head + args, capture_output=True, text=True, env=dict(os.environ))
    text = None
    if os.path.exists(out):
        with open(out) as fh:
            text = fh.read()
    return p, text


def shapes():
    d = fresh("in")
    for n in ("shapes", "reask", "subagent"):
        shutil.copy(os.path.join(KIT, "tests", "fixtures", "transcripts", "shadow-%s.synthetic.jsonl" % n), d)
    return d


MIXED = ("git status", "cat a", "cat a b", "pytest", "curl x", "git log | head -n 1", "mkdir -p z", "git status 2>&1", "cat .env",
         "ls /etc", "cd q && ls")


class Document(unittest.TestCase):
    def test_T24_population_and_sums(self):
        # a relative recorded cwd parks gate_error, so that call is outside the population. A bogus argument key does NOT: the raw shell
        # class declares no arg_keys, so production still denies it outside_grant (pinned here; the spec expected gate_error)
        doc = sr.replay([transcript(MIXED, extra_calls=(({"command": "ls"}, "rel/dir"),))], bash_coverage=True)
        bogus = sr.replay([transcript((), extra_calls=(({"command": "ls", "bogus": 1}, CWD),))], bash_coverage=True)
        self.assertEqual(bogus["bash_coverage"]["profiles"]["code"]["population"], 1)
        cov = doc["bash_coverage"]["profiles"]
        self.assertEqual(sorted(cov), ["code", "po", "read"])
        for p, b in cov.items():
            self.assertEqual((b["population"], b["not_in_population"]), (len(MIXED), 1), p)
            self.assertEqual(sum(b["by_class"].values()), b["population"])
            self.assertEqual(sum(b["e_by_reason"].values()), b["by_class"]["E"])
            self.assertEqual(sum(b["a_by_bsh_profile"].values()), b["by_class"]["A"])
            for c in bm.CLASSES:
                self.assertEqual(sum(r[c] for r in b["by_first_word"].values()), b["by_class"][c], (p, c))
        code = cov["code"]
        self.assertEqual(code["by_class"], {"A": 4, "B": 1, "C": 1, "D": 1, "E": 4})
        self.assertEqual(code["a_by_bsh_profile"], {"read_only": 3, "write_worktree": 1})
        self.assertEqual((code["stripped_stderr_redirect"], code["pipeline_output_filter"]), (1, 1))
        self.assertEqual(code["e_blocked_capability"]["credentials"], 1)
        self.assertEqual(code["by_first_word"]["git"], {"A": 2, "B": 0, "C": 0, "D": 0, "E": 1})
        self.assertEqual(cov["read"]["by_class"], {"A": 3, "B": 1, "C": 1, "D": 1, "E": 5})
        self.assertEqual(sr.replay([transcript(MIXED)], profiles=("all",), bash_coverage=True)["bash_coverage"]["profiles"], {})

    def test_T25_fixed_key_sets(self):
        b = sr.replay([transcript(("ls",))], bash_coverage=True)["bash_coverage"]
        self.assertEqual(list(b), ["definition", "profiles"])
        self.assertEqual(b["definition"], bm.DEFINITION)
        b = b["profiles"]["code"]
        self.assertEqual(list(b), ["population", "not_in_population", "by_class", "a_by_bsh_profile", "e_by_reason",
                                   "e_blocked_capability", "by_first_word", "stripped_stderr_redirect", "pipeline_output_filter"])
        self.assertEqual(tuple(b["by_class"]), ("A", "B", "C", "D", "E"))
        self.assertEqual(tuple(b["a_by_bsh_profile"]), ("read_only", "write_worktree"))
        self.assertEqual(tuple(b["e_by_reason"]), bm.E_REASONS)
        self.assertEqual(bm.E_REASONS, ("malformed", "syntax_unsupported", "redirect", "pipeline", "conditional_or_background", "cd_form",
                                        "too_many_segments", "env_prefix", "gate_error", "absolute_or_home_operand", "not_within_policy",
                                        "rule_no_match", "unknown_executable"))
        self.assertEqual(list(b["e_blocked_capability"]), [c["id"] for c in REG["capabilities"]] + ["other"])
        self.assertEqual(list(b["by_first_word"]), sorted(sr.EXE_LABELS) + ["other"])
        # an unknown key in any raw counter: the CLI exits 1 and writes nothing
        for key in ("by_class", "e_by_reason", "a_by_bsh_profile", "e_blocked_capability", "by_first_word"):
            script = ("import runpy, sys\nsys.path.insert(0, %r)\nfrom core import shadow_replay as sr\norig = sr._new_bash_cov\n"
                      "def bad():\n    st = orig()\n    st[%r]['zz'] = %s\n    return st\n"
                      "sr._new_bash_cov = bad\nsys.argv = [%r] + sys.argv[1:]\nrunpy.run_path(%r, run_name='__main__')\n"
                      % (KIT, key, "sr._Cnt()" if key == "by_first_word" else "0", BIN, BIN))
            p, text = run_cli([transcript(("ls",))], ["--bash-coverage"], script)
            self.assertEqual((p.returncode, text), (1, None), (key, p.stderr))
            self.assertIn("AssertionError", p.stderr)

    def test_T25b_sum_identities_asserted(self):
        for key, k2 in (("by_class", "A"), ("e_by_reason", "redirect"), ("a_by_bsh_profile", "read_only")):
            st = sr._new_bash_cov()
            st[key].add(k2)
            with self.assertRaises(AssertionError, msg=key):
                sr._bash_cov_doc({"code": st}, REG)
        st = sr._new_bash_cov()
        st["by_first_word"]["git"] = sr._Cnt(A=1)
        with self.assertRaises(AssertionError):
            sr._bash_cov_doc({"code": st}, REG)

    def test_T26_canaries(self):
        c = "CANARY" + "-"
        cmds = [c + "EXE --x", "ls --%sFLAG" % c, "cat %sOPERAND" % c, "cd %sCD && ls" % c, "%sENV=%sVAL ls" % (c.replace("-", "_"), c),
                "grep %sPAT f" % c, "find . -name '%sGLOB'" % c, "ls | grep %sSTAGE" % c, "ls > %sREDIR" % c, "echo '%sQUOTE'" % c,
                "cat <<EOF\n%sHEREDOC\nEOF" % c, "cat within_policy A", "ls /%sABS/x" % c, "git log %sREV" % c, "within_policy", "A"]
        d = transcript(cmds, cwd="/srv/%sCWD/proj" % c)
        p, text = run_cli([d], ["--bash-coverage"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("CANARY", text + p.stdout + p.stderr)
        doc = json.loads(text)
        body = json.dumps(doc["bash_coverage"])
        self.assertNotRegex(body, r"/[^/\s\"]+/")
        import hygiene
        for rule, rx in hygiene.SECRETS:
            self.assertIsNone(rx.search(text), rule)
        self.assertFalse(safety.token_shaped(text))
        b = doc["bash_coverage"]["profiles"]["code"]
        self.assertEqual(b["population"], len(cmds))
        self.assertGreaterEqual(sum(b["by_first_word"]["other"].values()), 3)

    def test_T27_determinism_and_flag_off(self):
        d = shapes()
        a, on1 = run_cli([d], ["--bash-coverage"])
        b, on2 = run_cli([d], ["--bash-coverage"])
        c, off = run_cli([d])
        self.assertEqual((a.returncode, b.returncode, c.returncode), (0, 0, 0), a.stderr + c.stderr)
        self.assertEqual(on1, on2)
        on, off = json.loads(on1), json.loads(off)
        self.assertEqual(off["bash_coverage"], "UNAVAILABLE")
        self.assertIsInstance(on["bash_coverage"], dict)
        self.assertEqual(json.dumps(dict(on, bash_coverage="UNAVAILABLE")), json.dumps(off))
        with open(os.path.join(KIT, "tests", "fixtures", "shadow-pre-bashcov-document.json")) as fh:
            before = json.load(fh)
        keep = {k: off[k] for k in before}
        keep["corpus"] = {k: v for k, v in off["corpus"].items() if k != "transcript_dirs"}
        self.assertEqual(json.dumps(keep, sort_keys=True), json.dumps(before, sort_keys=True))

    def test_T28_path_only_and_host_config(self):
        real = os.path.join(fresh("realfs"), "x.txt")
        with open(real, "w") as fh:
            fh.write("planted")
        os.chmod(real, 0)
        try:
            # the mapper's own calls are re-rooted: the planted file is never reached
            r = classify("cat " + real, cwd=os.path.dirname(real))
            head = sr.replay([transcript(("head " + real,), cwd=os.path.dirname(real))], bash_coverage=True)
            # PRE-EXISTING replay behaviour, without the mapper: a raw `cat` is an exec profile, so production binds (opens) the file
            # named in the command text, which is never re-rooted. The call parks gate_error and so is outside the population
            cat = sr.replay([transcript(("cat " + real,), cwd=os.path.dirname(real))], bash_coverage=True)
        finally:
            os.chmod(real, 0o600)
        self.assertEqual((r.cls, r.reason), ("B", None))
        head = head["bash_coverage"]["profiles"]["code"]
        self.assertEqual((head["e_by_reason"]["gate_error"], head["by_class"]["B"]), (0, 1))
        cat = cat["bash_coverage"]["profiles"]["code"]
        if os.geteuid():                               # root ignores the file mode
            self.assertEqual((cat["population"], cat["not_in_population"]), (0, 1))
        # the host's global git config is read by production. A flagging key (G4) only flags a path inside a repository found on disk, and
        # a path-only replay has none, so the unit stays A; a bare program name (`foo`) flags nothing at all. Pinned here: the spec
        # expected permission_edit for `core.pager = foo`
        for value, fail in (("foo", None), ('"a; b"', "fail_closed:global_unresolved_value")):
            home = fresh("pagerhome")
            with open(os.path.join(home, ".gitconfig"), "w") as fh:
                fh.write("[core]\n\tpager = %s\n" % value)
            with mock.patch.dict(os.environ, {"HOME": home, "XDG_CONFIG_HOME": os.path.join(home, "xdg")}):
                self.assertEqual(gitdir.global_state()["fail"], fail)
                r = classify("mkdir -p a/b")
            self.assertEqual((r.cls, r.reason, r.blocked), ("A", None, frozenset()), value)


if __name__ == "__main__":
    unittest.main()
