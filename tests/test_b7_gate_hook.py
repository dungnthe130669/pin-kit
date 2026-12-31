"""b7 part 2 exit tests (AUT-11): the PreToolUse hook adapter that puts the autonomy gate in front of the tool calls of one run on one
approved plan step. The hook is run as a real subprocess, under the fail-closed wrapper the gated launcher uses, with a synthetic PreToolUse
event on stdin. A test-only shim imports `_deploy` first (a checkout in a temp or home directory does not pass the deployment check, see
tests/_deploy.py); two tests run the real entry file without it. No model, no network, no client session."""
import fcntl, io, json, os, re, shutil, subprocess, sys, tempfile, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401
from test_b0b_review import Box, REG  # noqa: E402
from core import autonomy_gate as gate, autonomy_roles as ar, evidence_store, hook_contract  # noqa: E402
from adapters import claude_code_gate_hook as hook, claude_code_launch as L  # noqa: E402

ENTRY = os.path.join(KIT, "adapters", "claude_code_gate_hook.py")
WRAPPER = os.path.join(KIT, "adapters", "hook_failclosed.py")
ROLES = ar.load_roles(REG)
GOAL = "g-001"
T = "2026-01-01T00:00:00Z"
UID = 65534                                            # synthetic agent identity, never the test runner's uid
FAKE = os.path.join(KIT, "tests", "fixtures", "gated-launch", "fake_claude.py")
SHIM = "import sys\nsys.path[:0] = [%r, %r]\nimport _deploy\nfrom adapters import claude_code_gate_hook as h\nsys.exit(h.main())\n"


def step(step_id, role_id, grant, turns=10):
    return {"step_id": step_id, "role_id": role_id, "role_digest": ar.role_digest(ROLES[role_id]), "grant": grant,
            "budget": {"max_turns": turns}}


READER = step("gather", "researcher", ["read_workdir", "search_workdir"])
WRITER = step("edit-policy", "writer", ["read_workdir", "write_workdir", "permission_edit"])


class Base(unittest.TestCase):
    def setUp(self):
        self.box = Box()
        self.addCleanup(self.box.cleanup)
        b = self.box
        self.root, self.wd, self.log, self.cp, self.cfg, self.ev = (
            os.path.realpath(p) for p in (b.root, b.wd, b.log, b.cp, b.cfg, b.ev))
        self.shim = self.file("shim.py", SHIM % (KIT, os.path.join(KIT, "tests")))
        self.note = b.put("notes.md", "plain synthetic notes\n")

    def file(self, rel, text):
        p = os.path.join(self.root, rel)
        with open(p, "w") as f:
            f.write(text)
        return p

    def opts(self, st=READER, **over):
        o = {"--goal-id": GOAL, "--step": self.file("step-%s.json" % st["step_id"], json.dumps(st)), "--digest": ar.step_digest(st),
             "--log-dir": self.log, "--checkpoint-dir": self.cp, "--evidence": self.ev, "--workdir": self.wd,
             "--agent-uid": str(UID), "--agent-gids": str(UID), "--agent-config": self.cfg}
        o.update({"--" + k.replace("_", "-"): v for k, v in over.items()})
        return o

    def argv(self, st=READER, **over):
        return [x for kv in self.opts(st, **over).items() for x in kv]

    def event(self, tool="Read", args=None, **over):
        ev = {"hook_event_name": "PreToolUse", "tool_name": tool, "cwd": self.wd,
              "tool_input": {"file_path": self.note} if args is None else args,
              "tool_use_id": "toolu_placeholder_01", "session_id": "00000000-0000-4000-8000-000000000001"}
        ev.update(over)
        return json.dumps({k: v for k, v in ev.items() if v is not None}).encode()

    def command(self, argv, entry=None):
        return [sys.executable, "-I", WRAPPER, "--timeout", "30", "--", sys.executable, "-I", entry or self.shim] + argv

    def run_hook(self, data=None, st=READER, argv=None, entry=None, **over):
        p = subprocess.run(self.command(self.argv(st, **over) if argv is None else argv, entry),
                           input=self.event() if data is None else data, capture_output=True, timeout=60, cwd="/",
                           env={"PATH": os.environ.get("PATH", "")})
        self.assertEqual(p.stdout, b"", "the hook never writes to stdout (no permission decision of its own)")
        return p.returncode, p.stderr.decode()

    def blocked(self, result, *words):
        code, err = result
        self.assertEqual(code, 2, err)
        for w in words:
            self.assertIn(w, err)
        return err

    def questions(self):
        return gate.open_questions(GOAL, log_dir=self.log, anchor=self.box.anchor, evidence=self.box.store)

    def answer(self, qid, verdict="approve"):
        gate.answer(GOAL, qid, verdict, log_dir=self.log, anchor=self.box.anchor, evidence=self.box.store,
                    agent=self.box.ctx()["agent"], now=T)

    def both_at_once(self, ev, st):
        """Two hook processes started together on the same event -> their sorted exit codes."""
        path = self.file("event.json", ev.decode())
        with open(path, "rb") as a, open(path, "rb") as b:
            procs = [subprocess.Popen(self.command(self.argv(st)), stdin=f, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      cwd="/", env={"PATH": os.environ.get("PATH", "")}) for f in (a, b)]
            done = [(p.communicate(timeout=60), p.returncode) for p in procs]
        return sorted(code for _, code in done)

    def records(self):
        with open(os.path.join(self.log, GOAL + ".jsonl"), "rb") as f:
            return f.read()


def qid_of(err):
    return re.search(r"question (esc-[0-9a-z-]+)", err).group(1)


class AllowAndPark(Base):
    def test_allowed_call_is_not_blocked_and_is_logged(self):
        self.assertEqual(self.run_hook(), (0, ""))
        self.assertIn(b"allow", self.records())

    def test_human_call_is_parked_once_then_allowed_exactly_once(self):
        args = {"file_path": os.path.join(self.wd, "policy", "rules.json"), "content": "{}\n"}
        ev = self.event("Write", args)
        first = self.blocked(self.run_hook(ev, WRITER), "blocked park")
        q = qid_of(first)
        again = self.blocked(self.run_hook(ev, WRITER), "gate_open")
        self.assertEqual(qid_of(again), q)
        self.assertEqual([x["escalation_id"] for x in self.questions()], [q])
        self.answer(q)
        self.assertEqual(self.run_hook(ev, WRITER), (0, ""))
        repeat = self.blocked(self.run_hook(ev, WRITER), "blocked park")
        q2 = qid_of(repeat)
        self.assertNotEqual(q2, q)
        self.answer(q2)
        altered = self.event("Write", dict(args, content='{"x": 1}\n'))
        self.blocked(self.run_hook(altered, WRITER), "blocked park")
        self.assertEqual(self.run_hook(ev, WRITER), (0, ""))

    def test_approved_credential_read_is_allowed_again_while_the_bytes_are_the_same(self):
        ev = self.event("Read", {"file_path": self.box.put(".env", "PASSWORD=synthetic-only\n")})
        st = step("read-env", "researcher", ["read_workdir", "credentials"])
        self.answer(qid_of(self.blocked(self.run_hook(ev, st), "blocked park")))
        self.assertEqual(self.run_hook(ev, st), (0, ""))
        self.assertEqual(self.run_hook(ev, st), (0, ""))
        self.box.put(".env", "PASSWORD=synthetic-changed\n")
        self.blocked(self.run_hook(ev, st), "blocked park")

    def test_rejected_question_denies(self):
        ev = self.event("Write", {"file_path": os.path.join(self.wd, "policy", "rules.json"), "content": "{}\n"})
        self.answer(qid_of(self.blocked(self.run_hook(ev, WRITER))), "reject")
        self.blocked(self.run_hook(ev, WRITER), "blocked deny")

    def test_approval_is_not_consumed_twice_by_concurrent_hooks(self):
        ev = self.event("Write", {"file_path": os.path.join(self.wd, "policy", "rules.json"), "content": "{}\n"})
        self.answer(qid_of(self.blocked(self.run_hook(ev, WRITER))))
        self.assertEqual(self.both_at_once(ev, WRITER), [0, 2])

    def test_approved_credential_read_admits_two_hooks_at_once(self):
        ev = self.event("Read", {"file_path": self.box.put(".env", "PASSWORD=synthetic-only\n")})
        st = step("read-env", "researcher", ["read_workdir", "credentials"])
        self.answer(qid_of(self.blocked(self.run_hook(ev, st), "blocked park")))
        self.assertEqual(self.both_at_once(ev, st), [0, 0])

    def test_unrecorded_receipt_blocks(self):
        ev = self.event("Write", {"file_path": os.path.join(self.wd, "policy", "rules.json"), "content": "{}\n"})
        self.answer(qid_of(self.blocked(self.run_hook(ev, WRITER))))
        with mock.patch.object(gate, "record_receipt_persisted", side_effect=OSError("synthetic")):
            self.assertEqual(hook.run(self.argv(WRITER), ev), (2, "kit-gate-hook: blocked refused error"))

    def test_partially_allowed_search_is_blocked(self):
        self.box.put(".env", "PASSWORD=synthetic-only")
        args = {"pattern": "PASSWORD", "path": "."}
        call = {"goal_id": GOAL, "tool": "Grep", "args": args, "cwd": self.wd}
        probe = self.box.decide(call, set(READER["grant"]), ctx=self.box.ctx(executor="claude-code"))
        self.assertEqual((probe["outcome"], probe["partial"]), ("allow", True), "precondition: the gate allows this only partially")
        self.blocked(self.run_hook(self.event("Grep", args)), "partial")


class UnderTheLauncher(Base):
    """The documented command line through the real launcher, with the fake client of test_gated_launch.py."""

    def launch(self, hook_argv):
        bin_dir = os.path.join(self.root, "bin")
        os.makedirs(bin_dir, exist_ok=True)
        claude = os.path.join(bin_dir, "claude")
        shutil.copy(FAKE, claude)
        os.chmod(claude, 0o755)
        self.file(os.path.join("bin", "scenario.json"), json.dumps({"hook_event": json.loads(self.event())}))
        out, err = io.BytesIO(), io.StringIO()
        rc = L.launch(prompt="do it", workdir=self.wd, model="m-test", hook_argv=hook_argv, claude=claude,
                      environ={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.root},
                      managed_dir=os.path.join(self.root, "managed"), out=out, err=err, timeout=30)
        log = os.path.join(bin_dir, "log.json")
        ran = None
        if os.path.exists(log):
            with open(log) as f:
                ran = json.load(f)["hook"]
        return rc, err.getvalue(), ran

    def refused(self, hook_argv):
        rc, err, ran = self.launch(hook_argv)
        self.assertEqual((rc, ran), (L.REFUSED, None), err)
        self.assertIn("REFUSE [program_in_workdir]", err)

    def command_line(self, workdir=None):
        return [sys.executable, "-I", self.shim] + self.argv(workdir=workdir or self.wd)

    def test_launcher_runs_the_documented_command_line(self):
        os.symlink(self.wd, os.path.join(self.root, "wdlink"))
        for wd in (self.wd, os.path.join(self.root, "wdlink")):
            with self.subTest(wd=wd):
                rc, err, ran = self.launch(self.command_line(wd))
                self.assertEqual((rc, err), (0, ""))
                self.assertEqual(ran["rc"], 0)

    def test_only_the_workdir_itself_right_after_the_workdir_option(self):
        good = self.command_line()
        i = good.index("--workdir") + 1
        for name, argv in (("under it", good[:i] + [os.path.join(self.wd, "sub")] + good[i + 1:]),
                           ("other option", good[:i - 1] + ["--evidence"] + good[i:]),
                           ("attached spelling before", good[:i - 1] + ["--workdir=x"] + good[i:]),
                           ("second value", good + [self.wd]),
                           ("as the program", [self.wd] + good[1:])):
            with self.subTest(name=name):
                if name == "as the program":
                    rc, err, ran = self.launch(argv)
                    self.assertEqual((rc, ran), (L.REFUSED, None), err)     # a directory is not a program
                else:
                    self.refused(argv)

    def test_workdir_option_value_as_the_hook_program_stays_refused(self):
        prog = self.box.put("prog.sh", "#!/bin/sh\nexit 0\n")
        os.chmod(prog, 0o755)
        self.refused([prog, "--workdir", self.wd])


class FailClosed(Base):
    def test_hook_that_cannot_finish_is_blocked_by_the_wrapper_timeout(self):
        fd = os.open(self.ev, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)                  # the hook waits for this lock and never gets it
        argv = self.command(self.argv())
        argv[argv.index("--timeout") + 1] = "1"
        p = subprocess.run(argv, input=self.event(), capture_output=True, timeout=60, cwd="/",
                           env={"PATH": os.environ.get("PATH", "")})
        self.assertEqual((p.returncode, p.stdout), (2, b""), p.stderr)
        self.assertIn(b"timed out", p.stderr)

    def test_malformed_input(self):
        for data in (b"", b"not json", b"\xff\xfe", b"[]", self.event(tool_input=None, args={}).replace(b'"tool_input": {}, ', b""),
                     self.event(tool_input="text"), self.event(hook_event_name="PostToolUse"), self.event(cwd=None)):
            with self.subTest(data=data[:40]):  # trunc-ok: subtest label
                self.assertEqual(hook.run(self.argv(), data), (2, "kit-gate-hook: blocked refused bad_input"))

    def test_constants_that_are_not_json(self):
        good = self.event()
        for constant in (b"NaN", b"Infinity", b"-Infinity"):
            for data in (good[:-1] + b', "unused": ' + constant + b"}",
                         good.replace(b'"tool_input": {', b'"tool_input": {"x": [{"y": ' + constant + b"}], "),
                         good[:-1] + b', "unused": ' + constant + b', "unused": 1}'):
                with self.subTest(constant=constant, data=data[-60:]):  # trunc-ok: subtest label
                    self.assertEqual(hook.run(self.argv(), data), (2, "kit-gate-hook: blocked refused bad_input"))
        self.assertEqual(hook.run(self.argv(), self.event(unused="NaN -Infinity")), (0, ""), "the words in a string are JSON")

    def test_real_entry_file_blocks_bad_input(self):
        self.blocked(self.run_hook(b"{", entry=ENTRY), "bad_input")

    def test_real_entry_file_refuses_an_agent_with_the_hooks_own_uid(self):
        r = self.run_hook(entry=ENTRY, agent_uid=str(os.getuid()), agent_gids=",".join(map(str, {os.getgid(), *os.getgroups()})))
        self.blocked(r, "gate_error")

    def test_unknown_tool(self):
        self.blocked(self.run_hook(self.event("mcp__x__y", {})), "no_capability")

    def test_step_and_digest(self):
        self.blocked(self.run_hook(digest=ar.step_digest(WRITER)), "outside_grant")
        self.blocked(self.run_hook(digest="ABC"), "bad_args")
        for text in ("[]", "{", '"x"', " " * (1 << 17)):
            with self.subTest(text=text[:5]):  # trunc-ok: subtest label
                argv = self.argv(step=self.file("broken.json", text))
                self.assertEqual(hook.run(argv, self.event()), (2, "kit-gate-hook: blocked refused step_unreadable"))
        self.assertEqual(hook.run(self.argv(step=os.path.join(self.root, "absent.json")), self.event()),
                         (2, "kit-gate-hook: blocked refused step_unreadable"))

    def test_tampered_log(self):
        self.assertEqual(self.run_hook(), (0, ""))
        data = self.records()
        with open(os.path.join(self.log, GOAL + ".jsonl"), "wb") as f:
            f.write(data.replace(b"within_policy", b"within_polici", 1))
        self.blocked(self.run_hook(), "gate_error")

    def test_unusable_evidence_store(self):
        for ev in (os.path.join(self.root, "absent"), self.note):
            with self.subTest(ev=ev):
                self.blocked(self.run_hook(evidence=ev))

    def damage_an_uncited_blob(self):
        """Put a document no record cites into the store and overwrite its blob -> (path, original bytes)."""
        item = self.box.store.put(evidence_store.capture_file(self.box.put("doc.md", "synthetic document\n"), "doc"))
        blob = os.path.join(self.ev, "objects", item["content_sha256"])
        with open(blob, "rb") as f:
            original = f.read()
        os.chmod(blob, 0o644)
        with open(blob, "wb") as f:
            f.write(b"overwritten\n")
        self.assertTrue(self.box.store.verify(), "precondition: the store does not verify")
        return blob, original

    def test_damaged_evidence_store_blocks_an_allowed_call(self):
        self.damage_an_uncited_blob()
        self.blocked(self.run_hook(), "blocked refused store_unverified")

    def test_damaged_evidence_store_consumes_no_approval(self):
        ev = self.event("Write", {"file_path": os.path.join(self.wd, "policy", "rules.json"), "content": "{}\n"})
        self.answer(qid_of(self.blocked(self.run_hook(ev, WRITER))))
        blob, original = self.damage_an_uncited_blob()
        before = self.records()
        self.blocked(self.run_hook(ev, WRITER), "blocked refused store_unverified")
        self.assertEqual(self.records(), before)
        with open(blob, "wb") as f:
            f.write(original)
        self.assertEqual(self.run_hook(ev, WRITER), (0, ""))

    def test_operator_paths_inside_the_workdir(self):
        os.symlink(self.wd, os.path.join(self.root, "link"))
        for name in ("step", "log_dir", "checkpoint_dir", "evidence", "agent_config"):
            for path in (os.path.join(self.wd, "x"), self.wd, os.path.join(self.root, "link", "x")):
                with self.subTest(name=name, path=path):
                    self.assertEqual(hook.run(self.argv(**{name: path}), self.event()),
                                     (2, "kit-gate-hook: blocked refused path_in_workdir"))

    def test_cwd_outside_workdir(self):
        for cwd in (self.root, "relative", os.path.join(self.wd, "..")):
            with self.subTest(cwd=cwd):
                self.assertEqual(hook.run(self.argv(), self.event(cwd=cwd)),
                                 (2, "kit-gate-hook: blocked refused cwd_outside_workdir"))

    def test_bad_command_line(self):
        good = self.argv()
        i = good.index("--workdir")
        cases = [good[:i] + good[i + 2:], good + ["--step", self.note], good[:i] + ["--work"] + good[i + 1:],
                 self.argv(agent_uid="abc"), self.argv(agent_gids="1,,2"), self.argv(log_dir="relative"),
                 self.argv(workdir=os.path.join(self.root, "absent")), good + ["--extra", "1"], []]
        for argv in cases:
            with self.subTest(argv=argv[-2:]):
                self.assertEqual(hook.run(argv, self.event()), (2, "kit-gate-hook: blocked refused bad_args"))
        self.blocked(self.run_hook(argv=["--help"]), "bad_args")

    def test_no_content_or_secret_in_output(self):
        token = hook_contract.SYNTH["github-token"]
        args = {"file_path": os.path.join(self.wd, "policy", token), "content": token}
        err = self.blocked(self.run_hook(self.event("Write", args), WRITER))
        self.assertNotIn(token, err)
        self.assertNotIn(self.wd, err)

    def test_exception_blocks_without_its_text(self):
        with mock.patch.object(ar, "gate_step", side_effect=RuntimeError("synthetic detail")):
            self.assertEqual(hook.run(self.argv(), self.event()), (2, "kit-gate-hook: blocked refused error"))


if __name__ == "__main__":
    unittest.main()
