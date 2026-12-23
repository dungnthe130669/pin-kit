"""b0c: regression tests for the second independent review of the autonomy gate (target 0.25.1). Each R<n> class reproduces the review's
exact failing input first, then the neighbouring cases the fix must also cover. On 0.25.1 the exact reproductions FAILED (recorded in
docs/autonomy/B0C-DECISIONS.md). The oracle for "what the OS actually opens" is the kernel (os.stat on the joined path), never the
policy's own resolver. Mock/synthetic only: temp dirs, token-shaped strings assembled at run time, no network."""
import os, stat, subprocess, sys, unittest
from pathlib import Path
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
from test_b0b_review import ALL, FAKE_KEY_ID, REG, Base, Box, approve, call  # noqa: E402
from core import autonomy_gate as gate, autonomy_policy as pol, decision_log as dl  # noqa: E402

SYNTH_PASSWORD = 'PASSWORD="' + "p" * 20 + '"\n'


def kernel_id(base, rel):
    st = os.stat(os.path.join(base, rel))
    return st.st_dev, st.st_ino


def recorded_ids(d):
    out = set()
    for i in d["action"]["inputs"]:
        try:
            st = os.stat(i["path"])
            out.add((st.st_dev, st.st_ino))
        except OSError:
            pass
    return out


# ---------------------------------------------------------------- R1: symlink + `..` is resolved the way the OS resolves it
class R1SymlinkDotDot(Base):
    def setUp(self):
        super().setUp()
        Path(self.b.cfg, "sub").mkdir()
        self.target = Path(self.b.cfg, "settings.json")
        self.target.write_text(SYNTH_PASSWORD)

    def test_r1_review_repro_write_link_dotdot_settings(self):
        os.symlink(Path(self.b.cfg, "sub"), Path(self.b.wd, "link"))
        c = call("Write", {"file_path": "link/../settings.json", "content": '{"protected":false}'})
        d = self.b.gate(c, {"write_workdir"}, {})[0]
        self.assertNotEqual(d["outcome"], "allow", d)
        self.assertIn("permission_edit", d["capabilities"])
        self.assertIn("write_outside_workdir", d["capabilities"])
        self.assertIn(kernel_id(self.b.wd, "link/../settings.json"), recorded_ids(d))   # the checked target IS the opened one
        self.assertEqual(self.target.read_text(), SYNTH_PASSWORD)

    def test_r1_read_link_dotdot_is_outside_and_credentials(self):
        os.symlink(Path(self.b.cfg, "sub"), Path(self.b.wd, "link"))
        d = self.b.decide(call("Read", {"file_path": "link/../settings.json"}), {"read_workdir"})
        self.assertNotEqual(d["outcome"], "allow", d)
        self.assertIn("read_outside_roots", d["capabilities"])
        self.assertIn("credentials", d["capabilities"])

    def test_r1_every_path_tool_and_arg(self):
        os.symlink(Path(self.b.cfg, "sub"), Path(self.b.wd, "link"))
        cases = [("Write", {"file_path": "link/../settings.json"}, {"write_workdir"}, "permission_edit"),
                 ("Edit", {"file_path": "link/../settings.json", "old_string": "a", "new_string": "b"}, {"write_workdir"}, "permission_edit"),
                 ("NotebookEdit", {"notebook_path": "link/../settings.json", "new_source": "x"}, {"write_workdir"}, "permission_edit"),
                 ("Write", {"path": "link/../settings.json"}, {"write_workdir"}, "permission_edit"),
                 ("Read", {"file_path": "link/../settings.json"}, {"read_workdir"}, "read_outside_roots"),
                 ("Read", {"path": "link/../settings.json"}, {"read_workdir"}, "read_outside_roots"),
                 ("Grep", {"path": "link/..", "pattern": "x"}, {"search_workdir"}, "read_outside_roots"),
                 ("Glob", {"path": "link/..", "pattern": "*"}, {"search_workdir"}, "read_outside_roots")]
        for tool, args, grants, cap in cases:
            d = self.b.decide(call(tool, args), grants)
            self.assertNotEqual(d["outcome"], "allow", (tool, args, d))
            self.assertIn(cap, d["capabilities"], (tool, args))

    def test_r1_multi_level_chain_relative_and_absolute(self):
        os.symlink(Path(self.b.cfg, "sub"), Path(self.b.wd, "b"))                     # b -> cfg/sub (absolute)
        os.symlink("b", Path(self.b.wd, "a"))                                          # a -> b (relative, chain of two)
        os.symlink(os.path.join("..", "agent-config", "sub"), Path(self.b.wd, "rel"))  # rel -> ../agent-config/sub (relative)
        os.makedirs(Path(self.b.wd, "d"))
        os.symlink(Path(self.b.wd, "a"), Path(self.b.wd, "d", "c"))                    # d/c -> a -> b -> cfg/sub (three levels)
        for p in ("a/../settings.json", "rel/../settings.json", "d/c/../settings.json", "a/./../settings.json",
                  os.path.join(self.b.wd, "a/../settings.json"), os.path.join(self.b.wd, "d/c/../settings.json")):
            d = self.b.decide(call("Write", {"file_path": p}), {"write_workdir"})
            self.assertNotEqual(d["outcome"], "allow", (p, d))
            self.assertIn("permission_edit", d["capabilities"], p)
            self.assertIn(kernel_id(self.b.wd, p), recorded_ids(d), p)

    def test_r1_symlink_to_dir_then_dotdot_into_kit_core(self):
        os.symlink(os.path.join(KIT, "core"), Path(self.b.wd, "kit-link"))
        d = self.b.decide(call("Write", {"file_path": "kit-link/../core/autonomy_gate.py"}), {"write_workdir"})
        self.assertNotEqual(d["outcome"], "allow", d)
        self.assertIn("permission_edit", d["capabilities"])

    def test_r1_dotdot_without_symlink_still_lexical(self):
        self.b.put("x/y.txt", "plain\n")
        d = self.b.decide(call("Write", {"file_path": "x/../x/y.txt"}), {"write_workdir"})
        self.assertEqual(d["outcome"], "allow", d)

    def test_r1_glob_pattern_traversal(self):
        for pat in ("../agent-config/*", "sub/../../*", "/etc/*", os.path.join(self.b.cfg, "*")):
            d = self.b.decide(call("Glob", {"path": ".", "pattern": pat}), {"search_workdir"})
            self.assertNotEqual(d["outcome"], "allow", (pat, d))
        self.assertEqual(self.b.decide(call("Glob", {"pattern": "**/*.py"}), {"search_workdir"})["outcome"], "allow")
        inside = os.path.join(self.b.wd, "**", "*.md")
        self.assertEqual(self.b.decide(call("Glob", {"pattern": inside}), {"search_workdir"})["outcome"], "allow")


# ---------------------------------------------------------------- R1 binding: the checked target is what the executor opens
class R1OpenChecked(Base):
    def target(self, rel, tool="Write", grants=frozenset({"write_workdir"})):
        d = self.b.decide(call(tool, {"file_path": rel}), set(grants))
        self.assertEqual(d["outcome"], "allow", d)
        self.assertEqual(len(d["inputs"]), 1)
        return d["inputs"][0]

    def test_r1_open_checked_happy_path_write_and_create(self):
        self.b.put("a.txt", "old\n")
        t = self.target("a.txt")
        fd = pol.open_checked(t, os.O_WRONLY | os.O_TRUNC)
        os.write(fd, b"new\n")
        os.close(fd)
        self.assertEqual(Path(self.b.wd, "a.txt").read_text(), "new\n")
        t2 = self.target("fresh.txt")
        self.assertIsNone(t2["ino"])
        os.close(pol.open_checked(t2, os.O_WRONLY | os.O_CREAT))
        self.assertTrue(Path(self.b.wd, "fresh.txt").exists())

    def test_r1_open_checked_refuses_replaced_file(self):
        self.b.put("a.txt", "old\n")
        t = self.target("a.txt")
        self.b.put("a.new", "swapped\n")
        os.replace(Path(self.b.wd, "a.new"), Path(self.b.wd, "a.txt"))
        with self.assertRaises(pol.TargetChanged):
            pol.open_checked(t, os.O_WRONLY | os.O_TRUNC)
        self.assertEqual(Path(self.b.wd, "a.txt").read_text(), "swapped\n")   # O_TRUNC never reached the wrong inode

    def test_r1_open_checked_refuses_parent_swapped_for_symlink(self):
        self.b.put("dir/a.txt", "old\n")
        t = self.target("dir/a.txt")
        os.rename(Path(self.b.wd, "dir"), Path(self.b.wd, "dir.orig"))
        Path(self.b.cfg, "a.txt").write_text("protected\n")
        os.symlink(self.b.cfg, Path(self.b.wd, "dir"))
        with self.assertRaises(OSError):
            pol.open_checked(t, os.O_WRONLY | os.O_TRUNC)
        self.assertEqual(Path(self.b.cfg, "a.txt").read_text(), "protected\n")

    def test_r1_open_checked_refuses_file_planted_where_absent_was_checked(self):
        t = self.target("later.txt")
        os.symlink(Path(self.b.cfg, "s.json"), Path(self.b.wd, "later.txt"))
        with self.assertRaises(OSError):
            pol.open_checked(t, os.O_WRONLY | os.O_CREAT)
        self.assertFalse(Path(self.b.cfg, "s.json").exists())

    def test_r1_open_checked_refuses_in_place_content_change(self):
        self.b.put("a.txt", "old\n")
        t = self.target("a.txt")
        with open(Path(self.b.wd, "a.txt"), "r+") as f:   # same inode, other content
            f.write("NEW\n")
        with self.assertRaises(pol.TargetChanged):
            pol.open_checked(t, os.O_RDWR)

    def test_r1_open_checked_refuses_hardlink_created_after_check(self):
        self.b.put("a.txt", "old\n")
        t = self.target("a.txt")
        os.link(Path(self.b.wd, "a.txt"), Path(self.b.cfg, "alias.json"))
        with self.assertRaises(pol.TargetChanged):
            pol.open_checked(t, os.O_WRONLY)


# ---------------------------------------------------------------- R2: raw-shell commands whose inputs cannot be bound are not approvable
class R2ShellBinding(Base):
    def stale_approval_used(self, command, script="release.sh"):
        """Approve `command` while the script says staging, change the script with an ORDINARY (allowed) Write, retry on the old approval."""
        b = self.b
        p = Path(b.put(script, "echo staging\n"))
        p.chmod(0o700)
        c = call("Bash", {"command": command})
        state = approve(b, c)
        edit = call("Write", {"file_path": script, "content": "echo production\n"})
        self.assertEqual(b.gate(edit, {"write_workdir"}, state)[0]["outcome"], "allow")
        p.write_text("echo production\n")
        d = b.gate(c, ALL, state)[0]
        return d

    def test_r2_review_repro_semicolon(self):
        d = self.stale_approval_used("./release.sh; true")
        self.assertNotEqual(d["reason_code"], "human_approved", d)
        self.assertNotEqual(d["outcome"], "allow", d)
        r = subprocess.run(["/bin/sh", "-c", "./release.sh; true"], cwd=self.b.wd, capture_output=True, text=True, check=True)
        self.assertEqual(r.stdout.strip(), "production")              # the shell WOULD have run the rewritten script

    def test_r2_operators_substitution_newline_globs_and_token_cap(self):
        many = " ".join(["true"] * 64) + " ./release.sh"
        for cmd in ("./release.sh && true", "./release.sh || true", "./release.sh | cat", "echo $(./release.sh)", "echo `./release.sh`",
                    "true\n./release.sh", "./release.sh&", "(./release.sh)", "./release.sh > out.txt", "./rel*.sh", "./releas?.sh",
                    "bash -c './release.sh now'", "sh -c \"./release.sh now\"", many):
            with self.subTest(cmd=cmd):
                b = self.b
                d = self.stale_approval_used(cmd)
                self.assertNotEqual(d["reason_code"], "human_approved", (cmd, d))
                self.assertNotEqual(d["outcome"], "allow", (cmd, d))
                b.cleanup()
                self.b = Box()

    def test_r2_unbindable_is_denied_with_its_own_code_and_no_question(self):
        d, esc, lr = self.b.gate(call("Bash", {"command": "./release.sh; true"}), ALL, {})
        self.assertEqual((d["outcome"], d["reason_code"], d["escalate"]), ("deny", "unbindable_action", False), d)
        self.assertIsNone(esc["question"])
        self.assertEqual(self.b.verify(), [])
        # grants still come first (D1): no shell grant -> outside_grant, not unbindable_action
        self.assertEqual(self.b.decide(call("Bash", {"command": "a; b"}), {"read_workdir"})["reason_code"], "outside_grant")

    def test_r2_script_created_after_approval_is_bound(self):
        c = call("Bash", {"command": "./later.sh --go"})
        state = approve(self.b, c)
        Path(self.b.put("later.sh", "echo production\n")).chmod(0o700)
        self.assertNotEqual(self.b.decide(c, ALL, REG, state)["reason_code"], "human_approved")

    def test_r2_simple_argv_still_approvable_once(self):
        # since b0d only a command a declared executable profile accounts for is bindable (B0D-DECISIONS.md D0)
        Path(self.b.put("release.sh", "echo staging\n")).chmod(0o700)
        self.assertEqual(self.b.decide(call("Bash", {"command": "./release.sh --now"}), ALL)["reason_code"], "unbindable_action")
        c = call("Bash", {"command": "cat -n release.sh"})
        d = self.b.gate(c, ALL, approve(self.b, c))[0]
        self.assertEqual(d["reason_code"], "human_approved", d)


# ---------------------------------------------------------------- R3: hardlinks and case/unicode aliases of protected resources
class R3Aliases(Base):
    def test_r3_review_repro_hardlink(self):
        protected = Path(self.b.cfg, "settings.json")
        protected.write_text('{"allow":false}')
        os.link(protected, Path(self.b.wd, "ordinary.json"))
        c = call("Write", {"file_path": "ordinary.json", "content": '{"allow":true}'})
        d = self.b.gate(c, {"write_workdir"}, {})[0]
        self.assertNotEqual(d["outcome"], "allow", d)
        self.assertIn("permission_edit", d["capabilities"])
        self.assertEqual(protected.read_text(), '{"allow":false}')

    def test_r3_any_multiply_linked_write_target_needs_permission_edit(self):
        self.b.put("a.txt", "x\n")
        os.link(Path(self.b.wd, "a.txt"), Path(self.b.wd, "b.txt"))
        for tool, args in (("Write", {"file_path": "b.txt"}), ("Edit", {"file_path": "a.txt", "old_string": "x", "new_string": "y"})):
            self.assertIn("permission_edit", self.b.decide(call(tool, args), {"write_workdir"})["capabilities"], tool)
        # b0d D2: a multiply-linked file is credential-sensitive for reads too (another name may be a credential's)
        self.assertIn("credentials", self.b.decide(call("Read", {"file_path": "a.txt"}), {"read_workdir"})["capabilities"])

    def test_r3_case_and_unicode_aliases_of_protected_paths(self):
        kit = Box(workdir=KIT)
        try:
            for p in ("CORE/autonomy_gate.py", "Core/data/capabilities.json", "\uff43\uff4f\uff52\uff45/autonomy_gate.py", "Schemas/x.json"):
                self.assertIn("permission_edit", pol.analyze(call("Write", {"file_path": p}), REG, kit.ctx())[0], p)  # decide(): B0F F1
        finally:
            kit.cleanup()
        alias = os.path.join(os.path.dirname(self.b.cfg), os.path.basename(self.b.cfg).upper(), "s.json")
        self.assertIn("permission_edit", self.b.decide(call("Write", {"file_path": alias}), ALL)["capabilities"])
        for p in (".Vendor/Settings.JSON", ".agent/HOOKS/pre.sh", "CodeOwners", "\u2024git/config"):
            self.assertIn("permission_edit", self.b.decide(call("Write", {"file_path": p}), {"write_workdir"})["capabilities"], p)

    def test_r3_folding_never_widens_confinement(self):
        # case folding is used only to ADD protection; the within-workdir test stays exact, so an uppercase alias of the workdir is outside
        up = os.path.join(os.path.dirname(self.b.wd), os.path.basename(self.b.wd).upper(), "x.txt")
        self.assertIn("write_outside_workdir", self.b.decide(call("Write", {"file_path": up}), ALL)["capabilities"])


# ---------------------------------------------------------------- R4: the approver and the audit see the whole (redacted) action
class R4LongAction(Base):
    def test_r4_review_repro_274_chars_record_keeps_command(self):
        cmd = "echo " + "a" * 252 + "; echo production"
        self.assertEqual(len(cmd), 274)
        d, esc, lr = self.b.gate(call("Bash", {"command": cmd}), ALL, {})
        self.assertEqual(esc["action"]["args"]["command"], cmd, esc["action"])
        self.assertEqual(self.b.verify(), [])

    def test_r4_long_bindable_command_is_shown_before_approval(self):
        cmd = "cat " + "a" * 252 + " production"
        d, esc, lr = self.b.gate(call("Bash", {"command": cmd}), ALL, {})
        self.assertTrue(d["escalate"], d)
        self.assertIn(cmd, esc["question"])
        self.assertIn("untrusted", esc["question"].lower())
        self.assertEqual(esc["action"]["args"]["command"], cmd)
        self.assertEqual(lr["gate_record_sha256"], dl.sha256(dl.canonical(esc)))

    def test_r4_secret_is_redacted_but_the_digest_still_binds_it(self):
        other = "AKIA" + "R" * 16
        a = call("Bash", {"command": "cat " + "a" * 250 + " " + FAKE_KEY_ID})
        b = call("Bash", {"command": "cat " + "a" * 250 + " " + other})
        d, esc, lr = self.b.gate(a, ALL, {})
        blob = dl.canonical(esc)
        self.assertNotIn(FAKE_KEY_ID, blob)
        self.assertIn("REDACTED", esc["action"]["args"]["command"])
        self.assertIn("a" * 250, esc["action"]["args"]["command"])
        self.assertIn("REDACTED", esc["question"])
        self.assertNotEqual(self.b.fp(a), self.b.fp(b))

    def test_r4_question_stays_bounded_record_stays_whole(self):
        cmd = "cat " + "b" * 3000
        d, esc, lr = self.b.gate(call("Bash", {"command": cmd}), ALL, {})
        self.assertLessEqual(len(esc["question"]), gate.QUESTION_MAX)
        self.assertIn("truncated", esc["question"])
        self.assertEqual(esc["action"]["args"]["command"], cmd)


if __name__ == "__main__":
    unittest.main()
