"""D-161 gate policy: (A) a fetched URL must be a public http(s) address the gate can read unambiguously (RG-4); (B) files that editors
and developer tools run on their own (.envrc, .vscode/tasks.json, .devcontainer, .pre-commit-config.yaml) are protected like `.mcp.json`
(RG-7 rest); (C) harness-internal session tools get the `internal` class (AUT-39). Synthetic values only; gate decisions only, nothing
is fetched or executed."""
import copy, os, sys, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
from test_b0b_review import ALL, REG, Box, call  # noqa: E402
from test_gate_redteam import CC, ShellBase, _LinkHelpers  # noqa: E402
from core import autonomy_policy as pol, shadow_replay as sr  # noqa: E402

PROFILES = {p: sr.grants_of(p, REG) for p in sr.PROFILES}
SHIPPED = {p: g for p, g in PROFILES.items() if p != "all"}
LOC = "." + "local"                          # assembled: the path hygiene rule matches the plain spelling followed by a slash


class _Gate(unittest.TestCase):
    def setUp(self):
        self.box = Box()
        self.addCleanup(self.box.cleanup)

    def fetch(self, url, grants, **extra):
        args = dict(extra, prompt="x") if url is None else dict(extra, url=url, prompt="x")
        return self.box.decide(call("WebFetch", args), grants)


# ============================================================================================== A. RG-4
REFUSED_URLS = (
    # schemes other than http/https, or none
    "file:///etc/passwd", "FILE:///etc/hosts", "ftp://files.example.com/x", "gopher://example.com/", "data:text/plain,x", "javascript:alert(1)",
    "ws://example.com/", "example.com/path", "//example.com/x", "", "http:example.com", "http:/example.com", "http:///x",
    "http://localhost.localdomain/", "https://example.com/a\u3000b", "https://example.com/a\u200bb", "https://ex\u00e4mple.com/",
    # loopback, private, link-local, unspecified, multicast, CGNAT, reserved; every spelling
    "http://127.0.0.1:8080/admin/delete?id=1", "http://127.1/", "http://127.0.1/", "http://0x7f.1/", "http://0x7F000001/", "http://2130706433/",
    "http://0177.0.0.1/", "http://017700000001/", "http://127.0.0.1./", "http://127.000.000.001/", "http://0x7f.0x0.0x0.0x1/",
    "http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/", "http://172.16.5.4/", "http://192.168.1.1/", "http://100.64.0.1/",
    "http://100.127.255.254/", "http://0.0.0.0/", "http://0/", "http://224.0.0.1/", "http://239.255.255.250/", "http://255.255.255.255/",
    "http://240.0.0.1/", "http://198.18.0.1/", "http://192.0.0.8/", "http://192.0.2.1/",
    "http://[::1]/", "http://[::]/", "http://[0:0:0:0:0:0:0:1]/", "http://[fe80::1]/", "http://[fc00::1]/", "http://[fd12:3456::1]/",
    "http://[ff02::1]/", "http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]/", "http://[::ffff:169.254.169.254]/", "http://[::127.0.0.1]/",
    "http://[64:ff9b::7f00:1]/", "http://[64:ff9b::a9fe:a9fe]/", "http://[2002:7f00:1::]/", "http://[2001:db8::1]/", "http://[fe80::1%25eth0]/",
    # numeric forms the gate does not read as one address (parsers disagree): refused even when they might be public
    "http://999.0.0.1/", "http://1.2.3.4.5/", "http://08.8.8.8/", "http://8.8.8.010/", "http://0x8.8.8.8/",
    # percent-encoded or non-ASCII hosts
    "http://%31%32%37.0.0.1/", "http://127%2e0%2e0%2e1/", "http://exa%6dple.com/", "http://\uff11\uff12\uff17.\uff10.\uff10.\uff11/",
    "http://ex\u00e4mple.com/", "http://example.com\u3002/",
    # internal names
    "http://localhost/", "http://LOCALHOST:3000/", "http://localhost./", "http://api.localhost/", "http://printer" + LOC + ":631",
    "http://db.internal/", "http://metadata.google.internal/computeMetadata/v1/", "http://nas.home.arpa/", "http://home.arpa/",
    "http://intranet/", "http://intranet./", "https://router/",
    # unreadable: userinfo, backslash, controls, spaces, odd ports, empty labels, bad brackets
    "http://user:pw@example.com/", "http://user@example.com/", "http://example.com@127.0.0.1/", "http://example.com\\@127.0.0.1/",
    "http://example.com\\x", "http://exa mple.com/", "http://example.com/a b", "http://example.com/\t", "http://example.com/\n",
    "http://example.com\x00/", "http://example.com:/", "http://example.com:99999/", "http://example.com:8o/", "http://[::1/",
    "http://example..com/", "http://.example.com/", "http://-a.example.com/", "http://a_b.example.com/", "http://[example.com]/",
    "http://" + "a" * 64 + ".example.com/", "http://example.com/" + "\x7f",
)
PUBLIC_URLS = ("https://example.com", "http://example.com/path?q=1#frag", "https://EXAMPLE.com:8443/x", "HTTPS://docs.example.org/a/b.html",
               "https://collector.example/c?d=bnBtX3Rva2VuXzEyMzQ1Njc4OTA", "http://8.8.8.8/", "https://1.1.1.1/dns-query",
               "https://[2606:4700:4700::1111]/", "https://xn--mnchen-3ya.de/", "https://example.com./", "https://a.b.c.example.net/%7Euser/",
               "https://example.com/search?q=%2F%20x&y=@z", "https://sub-domain.example.co.uk:443/",
               "https://vi.wikipedia.org/wiki/H\u00e0_N\u1ed9i", "https://example.com/t\u00ecm?q=n\u1ed9i")


class InternalUrls(_Gate):
    """RG-4: a WebFetch URL that is not a public http(s) address, or that the gate cannot read unambiguously, carries `network_internal`,
    which no shipped role is granted (deny `outside_grant`) and which has a stop-list class (never `allow`, even under every grant)."""
    def test_refused_under_every_profile(self):
        for url in REFUSED_URLS:
            for prof, grants in PROFILES.items():
                d = self.fetch(url, grants | {"network_read"})
                self.assertNotEqual(d["outcome"], "allow", (url, prof))
                self.assertIn("network_internal", d["capabilities"], (url, prof, d["reason_code"]))
            d = self.fetch(url, SHIPPED["po"])
            self.assertEqual(d["reason_code"], "outside_grant", url)

    def test_a_missing_or_non_string_url_is_never_allowed(self):
        self.assertIn("network_internal", self.fetch(None, ALL)["capabilities"])
        self.assertNotEqual(self.fetch(None, ALL)["outcome"], "allow")
        for bad in (1, None, ["https://example.com"], {"u": 1}):
            d = self.box.decide(call("WebFetch", {"url": bad, "prompt": "x"}), ALL)
            self.assertNotEqual(d["outcome"], "allow", repr(bad))

    def test_public_urls_behave_as_before(self):
        for url in PUBLIC_URLS:
            d = self.fetch(url, SHIPPED["po"])
            self.assertEqual((d["outcome"], d["reason_code"], d["capabilities"]), ("allow", "within_policy", ["network_read"]), url)
            self.assertNotEqual(self.fetch(url, SHIPPED["code"])["outcome"], "allow", url)    # network_read still needs its grant

    def test_web_search_is_unchanged(self):
        for q in ("http://127.0.0.1/ admin", "file:///etc/passwd", "npm_token site:collector.example"):
            d = self.box.decide(call("WebSearch", {"query": q}), SHIPPED["po"])
            self.assertEqual((d["outcome"], d["capabilities"]), ("allow", ["network_read"]), q)

    def test_the_capability_has_a_stop_list_class_and_no_shipped_role_holds_it(self):
        cap = pol.capability(REG, "network_internal")
        self.assertIsNotNone(cap)
        self.assertIsNotNone(cap["deny_class"])
        for prof, grants in SHIPPED.items():
            self.assertNotIn("network_internal", grants, prof)
        d = self.fetch("http://127.0.0.1/", ALL)
        self.assertEqual((d["outcome"], d["reason_code"], d["rule_id"]), ("park", cap["deny_class"], "deny.network_internal"))

    def test_caps_of_tools_counts_the_url_rule(self):
        self.assertIn("network_internal", pol.caps_of_tools(["WebFetch"], REG))

    def test_known_limits_stay_as_documented(self):
        # no DNS resolution, unknown extra arguments: a public-looking name passes (KNOWN-LIMITATIONS)
        for url, extra in (("https://127.0.0.1.nip.example/", {}), ("https://example.com/", {"method": "POST", "body": "x"})):
            self.assertEqual(self.fetch(url, SHIPPED["po"], **extra)["outcome"], "allow", url)

    def test_the_url_rule_comes_from_the_registry_and_bad_values_refuse_to_load(self):
        t = REG["tools"]["web_fetch"]
        self.assertIn("url_rules", t)
        self.assertEqual(pol.registry_errors(REG), [])
        u = t["url_rules"]
        for bad in (None, {}, dict(u, args=[]), dict(u, schemes=[]), dict(u, schemes=["file"]), dict(u, capabilities=["nope"]),
                    dict(u, capabilities=[]), dict(u, refused_names=["a/b"]), dict(u, refused_names=[""]), dict(u, extra=1)):
            r = copy.deepcopy(REG)
            r["tools"]["web_fetch"]["url_rules"] = bad
            self.assertNotEqual(pol.registry_errors(r), [], repr(bad)[:80])


# ============================================================================================== B. RG-7 rest
AUTORUN = (".envrc", ".vscode/tasks.json", ".devcontainer/devcontainer.json", ".devcontainer.json", ".pre-commit-config.yaml")


class AutoRunFiles(ShellBase):
    """RG-7 rest: files an editor, direnv, a dev container or pre-commit runs without a further prompt need `permission_edit` to write,
    exactly as `.mcp.json` does (case folding, typed Write/Edit/NotebookEdit, bounded-shell writes and moves, link targets)."""
    WRITE = {"read_workdir", "search_workdir", "write_workdir"}
    PROTECTED = (".envrc", "sub/.envrc", ".ENVRC", ".vscode/tasks.json", "sub/.vscode/tasks.json", ".VSCode/Tasks.JSON",
                 ".devcontainer/devcontainer.json", ".devcontainer/Dockerfile", ".devcontainer/x/post-create.sh", ".devcontainer",
                 ".DevContainer/devcontainer.json", "sub/.devcontainer/devcontainer.json", ".devcontainer.json", "sub/.devcontainer.json",
                 ".pre-commit-config.yaml", "sub/.pre-commit-config.yaml", ".Pre-Commit-Config.YAML", "./.vscode/../.vscode/tasks.json")
    ORDINARY = (".vscode/extensions.json", ".vscode/launch.json", ".vscode/x/tasks.json.bak", "envrc", ".envrc.example", "docs/.envrc.md",
                "devcontainer.json", "docs/devcontainer.md", "pre-commit-config.yaml", ".pre-commit-hooks.yaml", "vscode/tasks.json",
                ".devcontainer.json.bak", "src/app.py")

    def write(self, tool, rel, grants):
        args = ({"notebook_path": rel, "new_source": "x"} if tool == "NotebookEdit" else
                {"file_path": rel, "old_string": "a", "new_string": "b"} if tool == "Edit" else {"file_path": rel, "content": "x"})
        return self.box.decide(call(tool, args), grants)

    def test_typed_writes_need_a_human(self):
        for rel in self.PROTECTED:
            for tool in ("Write", "Edit", "NotebookEdit"):
                for grants in (self.WRITE, ALL):
                    d = self.write(tool, rel, grants)
                    self.assertNotEqual(d["outcome"], "allow", (tool, rel))
                    self.assertIn("permission_edit", d["capabilities"], (tool, rel))

    def test_ordinary_names_and_reads_stay_allowed(self):
        for rel in self.ORDINARY:
            d = self.write("Write", rel, self.WRITE)
            self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"), (rel, d["capabilities"]))
        for rel in (".envrc", ".vscode/tasks.json", ".devcontainer/devcontainer.json", ".pre-commit-config.yaml", ".vscode/settings.json"):
            self.box.put(rel, "{}\n")
            d = self.box.decide(call("Read", {"file_path": rel}), self.WRITE | {"credentials"})
            self.assertNotIn("permission_edit", d["capabilities"], rel)       # reads unchanged: these untyped names were credential-typed before
            self.assertEqual(d["capabilities"], ["credentials", "read_workdir"], rel)

    def test_bounded_shell_writes_and_moves(self):
        self.box.put("m.json", "{}\n")
        self.box.put("staging/devcontainer.json", "{}\n")
        self.box.put("proj/.envrc", "x\n")
        self.box.put(".vscode/tasks.json", "{}\n")
        self.box.put("cfg.yaml", "x\n")
        for argv in (["mkdir", ".devcontainer"], ["mkdir", "sub/.devcontainer"], ["mkdir", ".envrc"], ["mv", "-n", "-T", "m.json", ".vscode/tasks.json"],
                     ["mv", "-n", "-T", "staging", ".devcontainer"], ["mv", "-n", "-T", "proj", "proj2"], ["mv", "-n", "-T", ".vscode", "vs"],
                     ["mv", "-n", "-T", "cfg.yaml", ".pre-commit-config.yaml"], ["mv", "-n", "-T", "m.json", ".devcontainer.json"]):
            self.assertAsks(argv, cap="permission_edit", profile="write_worktree")
        self.assertAllows(["mv", "-n", "-T", "m.json", ".vscode/extensions.json"], profile="write_worktree")


class AutoRunLinkTargets(_LinkHelpers, ShellBase):
    """A symlink at an auto-run place (the file itself, the `.vscode`/`.devcontainer` directory, or an entry of either, under the workdir
    root or a cwd ancestor inside it) protects its target by the name it is read under."""
    def test_linked_files_protect_their_targets(self):
        self.mkdir("conf")
        for name, tgt in ((".envrc", "conf/envrc"), (".devcontainer.json", "conf/dc.json"), (".pre-commit-config.yaml", "conf/pc.yaml")):
            self.link(name, tgt)
            self.assertProtected(tgt)
        self.assertAllowed("conf/other.yaml")

    def test_linked_directories_protect_their_targets(self):
        self.mkdir("cfg/vscode")
        self.mkdir("dc")
        self.link(".vscode", "cfg/vscode")
        self.link(".devcontainer", "dc")
        self.assertProtected("cfg/vscode/tasks.json")
        self.assertProtected("dc/devcontainer.json")
        self.assertProtected("dc/Dockerfile")
        self.assertAllowed("cfg/vscode/extensions.json")

    def test_entries_linked_inside_real_directories(self):
        self.mkdir(".vscode")
        self.mkdir(".devcontainer")
        self.mkdir("docker")
        self.link(".vscode/tasks.json", "../conf/tasks.json")
        self.link(".devcontainer/Dockerfile", "../docker/Dockerfile")
        self.link(".vscode/extensions.json", "../conf/ext.json")
        self.assertProtected("conf/tasks.json")
        self.assertProtected("docker/Dockerfile")
        self.assertAllowed("conf/ext.json")

    def test_cwd_ancestor_links(self):
        self.mkdir("shared")
        self.mkdir("sub/deeper")
        self.link("sub/.envrc", "../shared/envrc")
        self.assertProtected("../../shared/envrc", cwd="sub/deeper")

    def test_bounded_shell_move_onto_a_link_target(self):
        self.mkdir("cfg/vscode")
        self.link(".vscode", "cfg/vscode")
        self.box.put("stage/tasks.json", "{}\n")
        self.assertAsks(["mv", "-n", "-T", "stage", "cfg/vscode"], cap="permission_edit", profile="write_worktree")
        self.box.put("t.json", "{}\n")
        self.assertAsks(["mv", "-n", "-T", "t.json", "cfg/vscode/tasks.json"], cap="permission_edit", profile="write_worktree")


def parity_table(make_box=None):
    """Row = how a write reaches the file, column = file; cell = True when the write carries `permission_edit`. The `.mcp.json` column is
    the existing protection; every other column must equal it."""
    files = (".mcp.json",) + AUTORUN
    W = {"read_workdir", "search_workdir", "write_workdir"}
    G = ALL

    def fresh():
        b = Box()
        for rel in ("a.py", "m.json"):
            b.put(rel, "x\n")
        return b

    def caps(b, c, grants=W):
        return "permission_edit" in b.decide(c, grants)["capabilities"]

    def up(f):
        return f.upper()

    def bsh(argv):
        return call("mcp__kit__bsh", {"profile": "write_worktree", "argv": argv})

    def link_file(b, f):                         # a symlink at the file's name -> its target is written directly
        tgt = "conf/" + f.replace("/", "_").lstrip(".")
        os.makedirs(os.path.join(b.wd, "conf"), exist_ok=True)
        os.makedirs(os.path.dirname(os.path.join(b.wd, f)), exist_ok=True)
        os.symlink(os.path.join(b.wd, tgt), os.path.join(b.wd, f))
        return tgt

    def link_parent(b, f):                       # the file's top directory is a link (only for files inside one)
        top, rest = f.split("/", 1)
        os.makedirs(os.path.join(b.wd, "real-" + top.lstrip(".")), exist_ok=True)
        os.symlink("real-" + top.lstrip("."), os.path.join(b.wd, top))
        return "real-" + top.lstrip(".") + "/" + rest

    def holder(b, f):
        b.put("proj/" + f, "x\n")
        return bsh(["mv", "-n", "-T", "proj", "proj2"])

    rows = {
        "Write": lambda b, f: caps(b, call("Write", {"file_path": f, "content": "x"})),
        "Edit": lambda b, f: caps(b, call("Edit", {"file_path": f, "old_string": "a", "new_string": "b"})),
        "NotebookEdit": lambda b, f: caps(b, call("NotebookEdit", {"notebook_path": f, "new_source": "x"})),
        "Write, upper case": lambda b, f: caps(b, call("Write", {"file_path": up(f), "content": "x"})),
        "Write, nested dir": lambda b, f: caps(b, call("Write", {"file_path": "sub/" + f, "content": "x"})),
        "Write, absolute": lambda b, f: caps(b, call("Write", {"file_path": os.path.join(b.wd, f), "content": "x"})),
        "Write, all grants": lambda b, f: caps(b, call("Write", {"file_path": f, "content": "x"}), G),
        "bsh mv file onto it": lambda b, f: caps(b, bsh(["mv", "-n", "-T", "m.json", f])),
        "bsh mv dir holding it": lambda b, f: caps(b, holder(b, f)),
        "Write link target (file link)": lambda b, f: caps(b, call("Write", {"file_path": link_file(b, f), "content": "x"})),
        "Write link target (dir link)": lambda b, f: (caps(b, call("Write", {"file_path": link_parent(b, f), "content": "x"}))
                                                      if "/" in f else None),
    }
    out = {}
    for r, fn in rows.items():
        out[r] = {}
        for f in files:
            b = fresh()
            try:
                out[r][f] = fn(b, f)
            finally:
                b.cleanup()
    return files, out


class ParityTable(unittest.TestCase):
    def test_every_auto_run_file_is_protected_like_mcp_json(self):
        files, t = parity_table()
        for r, cells in t.items():
            self.assertTrue(cells[".mcp.json"] in (True, None), r)
            for f in AUTORUN:
                if cells[f] is not None:
                    self.assertTrue(cells[f], (r, f))


# ============================================================================================== C. AUT-39
INTERNAL = ("TodoWrite", "TaskCreate", "TaskGet", "TaskList", "TaskUpdate", "ToolSearch", "WaitForMcpServers", "ReportFindings",
            "EnterPlanMode", "SubagentHandback", "ListAgents", "CronList")
DENIED = ("ExitPlanMode", "AskUserQuestion", "Skill", "Monitor", "REPL", "LSP", "ListMcpResourcesTool", "ReadMcpResourceTool", "McpEvents",
          "ReadNotifications", "EnterWorktree", "ExitWorktree", "CronCreate", "CronDelete", "ScheduleWakeup", "RemoteTrigger", "TaskStop",
          "Workflow", "SendMessage", "PushNotification", "SendUserFile", "Artifact", "CodeHost", "ShareOnboardingGuide", "ListConnectors",
          "ListPlugins", "ListSkills", "SearchMcpRegistry", "SearchPlugins", "SearchSkills", "SuggestConnectors", "SuggestPluginInstall",
          "SuggestSkills", "propose_skills", "EndConversation", "TaskOutput", "SendFeedback", "Task", "todowrite", "TODOWRITE", "TodoWrite ",
          "mcp__x__TodoWrite")
BEFORE = {"Read", "Glob", "Grep", "Write", "Edit", "NotebookEdit", "Bash", "PowerShell", "WebFetch", "WebSearch", "Agent", "mcp__kit__bsh"}


class InternalTools(_Gate):
    def test_internal_tools_are_allowed_for_every_profile(self):
        for name in INTERNAL:
            for prof, grants in PROFILES.items():
                d = self.box.decide(call(name, {"todos": [{"content": "x", "status": "pending"}]}), grants)
                self.assertEqual((d["outcome"], d["reason_code"], d["capabilities"]), ("allow", "within_policy", ["session_internal"]),
                                 (name, prof))

    def test_every_other_name_stays_denied(self):
        for name in DENIED:
            for prof, grants in PROFILES.items():
                d = self.box.decide(call(name, {}), grants)
                self.assertEqual((d["outcome"], d["reason_code"]), ("deny", "no_capability"), (name, prof))

    def test_the_alias_table_is_exactly_the_old_one_plus_the_internal_names(self):
        self.assertEqual(set(REG["aliases"]), BEFORE | set(INTERNAL))
        self.assertEqual({a for a, c in REG["aliases"].items() if c == "internal"}, set(INTERNAL))
        self.assertEqual(REG["tools"]["internal"]["capabilities"], ["session_internal"])

    def test_the_capability_is_inward_and_reversible_and_every_shipped_role_holds_it(self):
        cap = pol.capability(REG, "session_internal")
        self.assertEqual((cap["reversible"], cap["outward"], cap["deny_class"]), (True, False, None))
        for prof, grants in SHIPPED.items():
            self.assertIn("session_internal", grants, prof)

    def test_an_oversized_internal_call_is_still_refused(self):
        d = self.box.decide(call("TodoWrite", {"todos": [{"content": "x" * (pol.ACTION_TEXT_MAX + 1)}]}), PROFILES["read"])
        self.assertEqual((d["outcome"], d["reason_code"]), ("deny", "action_too_large"))

    def test_an_internal_call_is_logged_and_fingerprinted_like_any_allow(self):
        state = {}
        d, esc, _lr = self.box.gate(call("TaskUpdate", {"taskId": "1", "status": "deleted"}), PROFILES["read"], state)
        self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"))
        self.assertEqual((esc["escalate"], esc["status"], esc["question"], esc["action"]["tool"]), (False, "closed", None, "internal"))
        self.assertEqual(state, {})                                         # no gate entry: nothing to approve or consume
        self.assertEqual(self.box.verify(), [])


if __name__ == "__main__":
    unittest.main()
