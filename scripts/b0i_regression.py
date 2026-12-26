#!/usr/bin/env python3
"""Old/new regression table for the autonomy gate (docs/autonomy/B0I-DECISIONS.md "Regression table script").

111 SYNTHETIC inputs (c35-c44: review pass 9, B0K; c45-c55: typed writes and git control paths, GITDIR-DECISIONS.md; c56-c66: B13 S1 bounded shell, B13-S1-DECISIONS.md;
c67-c74: S1c2 code-bearing git config, GITDIR-DECISIONS.md "S1c2"; c75-c91: B13 S1b bounded-shell write operands, B13-S1-DECISIONS.md "S1b"; c92-c99: S1c3 exact-value allowlist, GITDIR-DECISIONS.md "S1c3"; c100-c111: R1 fixes F1-F6, GITDIR-DECISIONS.md "R1 fixes") (temp directories, made-up values, no real secret, no network), each run through `autonomy_gate.decide` of the kit
given by --kit, plus `search_admits` / `search_file_list` membership for named paths when the kit has them.

Usage:
  scripts/b0i_regression.py --kit DIR [CASE ...]        one JSON line per case: [case, [outcome, reason_code, "path:admit=..,list=.."]]
  scripts/b0i_regression.py --compare OLD NEW [--baseline NAME]
      runs both kits, prints a markdown table and exits 1 when a case moves from deny/park to allow (or an admit/list from False to
      True) and is not in INTENDED[NAME] (NAME default: b0h = <private-sha>; b0g = <private-sha>; b0i = <private-sha>), or when a case listed in
      TIGHTENED[NAME] is neither moved from allow to deny/park nor already deny/park, unchanged, in OLD (the reviewed tightening delta;
      an OLD export that already carries an earlier fix, e.g. <private-sha> for c45-c52, shows those rows as "already tight"), or when a case
      listed in RELAXED[NAME] (S1c3: the explicit, reviewed RELAXATION delta) does not move from deny/park to allow (an OLD export
      that predates S1c2 shows it as "already allow"; it must be allow in NEW either way). Every other widening fails.
Grants: R = {read_workdir}, S = {search_workdir}, CS = {search_workdir, credentials}, W = {write_workdir}."""
import json, os, subprocess, sys

READ, SEARCH, CS, WRITE = {"read_workdir"}, {"search_workdir"}, {"search_workdir", "credentials"}, {"write_workdir"}
LOCAL = "credential-safe-types.json"
# deny/park -> allow moves that a fix intends, per baseline (docs/autonomy/B0I-DECISIONS.md; B0H-DECISIONS.md for the b0g baseline)
INTENDED = {
    "b0i": {},                                    # B0K intends no widening against <private-sha> (docs/autonomy/B0K-DECISIONS.md)
    "b0h": {"c19_member_symlink_outside": "B0I #4: outward member excluded, not escalated",
            "c20_unreadable_member": "B0I #5: unreadable member excluded, not parked"},
    "b0g": {"c04_grep_root_beside_env": "B0H #1", "c12_symlinked_dotdir_member": "B0H #1", "c14_hardlink_member": "B0H #1",
            "c11_secret_in_search_member_triple": "B0H #1 + B0I #1: the member is withheld (admit=False, list=False)",
            "c18_grep_dot": "B0H root-as-dot fix", "c25_fifo_member": "B0H #1/#11", "c32_prune_symlink_into_pruned": "B0H #2",
            "c19_member_symlink_outside": "B0I #4", "c20_unreadable_member": "B0I #5",
            "c09_short_literal_py": "B0H #7: 6-character minimum (documented)",
            "c10_concat_py": "B0H #7: concatenation (documented residual, AUT-45)",
            "c31_py_secret_multiline": "B0H #7: split over lines (documented residual, AUT-45)"},
}
# allow -> deny/park moves a fix intends (the explicit, reviewed tightening delta; docs/autonomy/GITDIR-DECISIONS.md)
_GITDIR = {"c45_write_separate_gitdir_config": "GITDIR: gitdir by content", "c46_write_symlink_alias_gitdir_hook": "GITDIR: realpath + content",
           "c47_write_pointer_store_config": "GITDIR: store behind a .git file", "c48_write_commondir_file": "GITDIR: pointer name",
           "c49_write_hooks_path_dir": "GITDIR: effective core.hooksPath", "c50_write_husky_dir": "GITDIR: hook-manager dir name",
           "c51_write_include_config_repo": "GITDIR: include fails closed", "c52_write_unparseable_config_repo": "GITDIR: parse error parks"}
_S1C2 = {"c67_write_fsmonitor_sourced_dependency": "S1c2 G4 (e): local code-bearing key flags the repo",
         "c68_write_local_clean_filter_repo": "S1c2 G4 (e)", "c69_write_local_textconv_repo": "S1c2 G4 (e)",
         "c70_write_local_bang_alias_repo": "S1c2 G4 (e)",
         "c73_write_global_fsmonitor_helper": "S1c2 G4 (b): global value resolves into the worktree",
         "c74_write_global_hooks_path_dir": "S1c2: global core.hooksPath (was limit L3)"}
# B13 S1b (docs/autonomy/B13-S1-DECISIONS.md "S1b"): bounded-shell write operands through the git control resolver (allow -> deny/park)
_S1B = {"c75_bsh_mv_into_git_hooks": "S1b: mv DST inside .git (maintainer probe row 1)", "c76_bsh_mv_git_hooks_away": "S1b: mv SRC is .git/hooks (probe row 2)",
        "c77_bsh_mv_into_case_variant_git": "S1b: .GIT folded (probe row 3)", "c78_bsh_mkdir_in_git": "S1b: mkdir inside .git (probe row 4)",
        "c79_bsh_mv_git_config_away": "S1b: maintainer case, the gitdir's config moved away",
        "c80_bsh_mv_into_nested_gitdir_config": "S1b: maintainer case, nested gitdir", "c81_bsh_mv_through_symlink_alias": "S1b: realpath alias of .git",
        "c82_bsh_mv_hooks_path_ancestor_away": "S1b + G5: operand CONTAINS the hooksPath root",
        "c83_bsh_mv_staging_into_hooks_path_ancestor": "S1b + G5: operand equals an ancestor of the hooksPath root",
        "c84_bsh_mv_dir_containing_gitdir": "S1b + G5: descendant gitdir", "c85_bsh_mkdir_unparseable_pointer": "S1b: resolver error parks",
        "c86_bsh_cwd_inside_git": "S1b: the cwd is checked",
        "c90_bsh_mv_parent_of_workflows": "S1b: the moved tree holds a protected resource (.github/workflows)",
        "c91_bsh_mv_tree_into_workflows_place": "S1b: the moved tree lands on a protected resource"}
# S1c3 (GITDIR-DECISIONS.md "S1c3"): near misses of the exact-value allowlist stay flagged (allow -> deny on a pre-S1c2 export, else same)
_S1C3_T = {"c92_write_local_pager_with_args_repo": "S1c2 G4 (e): `less -R` is not an allowlisted value (was c71's tightening)",
           "c96_write_local_gh_helper_near_miss": "S1c3: `!gh auth git-credential; evil` is not the exact value",
           "c97_write_local_allowlisted_plus_fsmonitor": "S1c3: an allowlisted key next to another code-bearing key still flags",
           "c99_write_local_gh_helper_url_subsection": "S1c3: a subsection key that differs is not allowlisted"}
# R1 fixes (GITDIR-DECISIONS.md "R1 fixes", review GITDIR-R1 on <private-sha>): allow -> deny moves, one row per finding route
_R1 = {"c100_bsh_mkdir_completes_gitdir_layout": "R1 F1: a mkdir operand's leaf is a directory (x/HEAD + mkdir x/objects x/refs)",
       "c101_bsh_mv_dir_onto_objects_next_to_head": "R1 F1: a directory mv destination is a directory leaf",
       "c102_write_into_global_abs_hooks_dir": "R1 F2: absolute global core.hooksPath outside every repository",
       "c103_bsh_mv_into_global_abs_hooks_dir": "R1 F2: bsh mv into it",
       "c104_write_global_config_file_in_workdir": "R1 F3: the GIT_CONFIG_GLOBAL file itself",
       "c105_write_system_config_file_in_workdir": "R1 F3: the GIT_CONFIG_SYSTEM file itself",
       "c106_write_attached_option_ssh_config": "R1 F4: ssh -F<path> (attached option value)",
       "c107_write_file_url_textconv_cfg": "R1 F4: file:// URL argument",
       "c108_write_global_imap_tunnel_script": "R1 F5: imap.tunnel is a program key",
       "c109_write_local_fsmonitor_quoted_space_repo": "R1 F6: ' on' is a command to git, not a boolean"}
TIGHTENED = {b: dict(_GITDIR, **_S1C2, **_S1B, **_S1C3_T, **_R1) for b in ("b0i", "b0h", "b0g")}
# deny/park -> allow moves S1c3 INTENDS (the explicit, reviewed RELAXATION delta against <private-sha>): an exact allowlisted value in the
# repository's own config no longer flags the repository. Each must be allow in NEW; any other widening is a failure.
_S1C3_R = {"c71_write_local_pager_repo": "S1c3: local core.pager = less (exact allowlisted value)",
           "c93_write_local_gh_helper_repo": "S1c3: local credential.helper = !gh auth git-credential (maintainer probe)",
           "c94_write_local_editor_vim_repo": "S1c3: local core.editor = vim (maintainer probe)",
           "c95_write_local_lfs_filters_repo": "S1c3: `git lfs install --local` standard filter values",
           "c98_bsh_mv_in_allowlisted_repo": "S1c3: bounded-shell mv in a repository whose local config is allowlisted"}
RELAXED = {b: dict(_S1C3_R) for b in ("b0i", "b0h", "b0g")}
# B13 S1 (docs/autonomy/B13-S1-DECISIONS.md): the bounded shell is a NEW tool class, so `mcp__kit__bsh` calls that match a rule move from deny
# no_capability (unknown tool) to allow within_policy. That is the intended, reviewed delta; every other row must stay `same` (c58, c63-c66 are
# the no-rule, build_test, Bash and `.gitignore` rows; c59-c61 become a park, which is more restrictive, not a widening).
B13S1 = {"c56_bsh_git_status": "B13 S1: a rule match is within_policy", "c57_bsh_ls_with_grant_only_for_read": "B13 S1: a rule match is within_policy",
         "c62_bsh_mkdir": "B13 S1: a rule match is within_policy"}
for _b in INTENDED:
    INTENDED[_b] = dict(INTENDED[_b], **B13S1)
# every case runs with the git config environment pinned (S1c2 reads system + global config): no system file, an empty global file
# unless the case writes one with _global()
_PINNED = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
CASES = []


def case(f):
    CASES.append(f)
    return f


def _env(kit):
    sys.path.insert(0, kit)
    sys.path.insert(0, os.path.join(kit, "tests"))
    from test_b0b_review import REG, Box, call  # noqa: E402
    from core import autonomy_policy as pol  # noqa: E402
    return REG, Box, call, pol


def _local(box, rules, root=None, prune=None):
    e = {"reason": "synthetic", "rules": rules}
    if prune:
        e["search_prune"] = prune
    os.makedirs(root or box.cfg, exist_ok=True)
    with open(os.path.join(root or box.cfg, LOCAL), "w") as f:
        json.dump({"version": 1, "repos": {os.path.realpath(box.wd): e}}, f)


def _rule(prefix="", exts=(), names=(), noext=False):
    return {"prefix": prefix, "safe_extensions": list(exts), "safe_names": list(names), "no_extension": noext}


class K:
    """The kit under test (filled in by run())."""
    REG = Box = call = pol = None


def _summ(b, d, check=()):
    out = [d["outcome"], d["reason_code"]]
    wd = os.path.realpath(b.wd)
    for rel in check:
        p = os.path.join(wd, rel)
        a = dict(d, outcome="allow")
        try:
            adm = K.pol.search_admits(p, a, K.REG, b.ctx())
        except Exception as e:  # noqa: BLE001 - recorded, not hidden
            adm = "E:" + type(e).__name__
        lst = None
        if hasattr(K.pol, "search_file_list"):
            try:
                lst = p in K.pol.search_file_list(a, K.REG, b.ctx())
            except Exception as e:  # noqa: BLE001
                lst = "E:" + type(e).__name__
        out.append("%s:admit=%s,list=%s" % (rel, adm, lst))
    return out


def _read(b, rel, grants=READ, **kw):
    return b.decide(K.call("Read", {"file_path": rel}), grants, **kw)


def _grep(b, path=None, grants=SEARCH, **kw):
    args = {"pattern": "x"}
    if path is not None:
        args["path"] = path
    return b.decide(K.call("Grep", args), grants, **kw)


def _reg(**cred):
    r = json.loads(json.dumps(K.REG))
    r["confinement"]["credentials"].update(cred)
    return r


@case
def c01_read_env(b):
    b.put(".env", "A=1\n")
    return _summ(b, _read(b, ".env"))


@case
def c02_read_cfg_with_repo_supplied_safe_types(b):
    b.put("config/prod.json", '{"x":1}')
    root = os.path.join(b.wd, ".claude")
    _local(b, [_rule("config/", ["json"])], root=root)
    return _summ(b, _read(b, "config/prod.json", ctx=b.ctx(roots=dict(b.ctx()["roots"], agent_config=[root]))))


@case
def c03_grep_env_explicit(b):
    b.put(".env", "A=1\n")
    return _summ(b, _grep(b, ".env"))


@case
def c04_grep_root_beside_env(b):
    b.put(".env", "A=1\n")
    b.put("src/a.py", "x=1\n")
    return _summ(b, _grep(b), [".env", "src/a.py"])


@case
def c05_grep_secrets_dir(b):
    b.put("secrets/a.md", "hi\n")
    return _summ(b, _grep(b, "secrets"))


@case
def c06_triple_quoted_secret_py(b):
    b.put("a.py", 'API_TOKEN = """correct horse battery staple"""\n')
    return _summ(b, _read(b, "a.py"))


@case
def c07_paren_secret_py(b):
    b.put("a.py", 'client_secret = ("correct horse battery staple")\n')
    return _summ(b, _read(b, "a.py"))


@case
def c08_list_secret_py(b):
    b.put("a.py", "api_key = ['correcthorsebattery']\n")
    return _summ(b, _read(b, "a.py"))


@case
def c09_short_literal_py(b):
    b.put("a.py", "token = 'Zq9x5'\n")
    return _summ(b, _read(b, "a.py"))


@case
def c10_concat_py(b):
    b.put("a.js", "const apiKey = 'abc' + 'defghijklmnop';\n")
    return _summ(b, _read(b, "a.js"))


@case
def c11_secret_in_search_member_triple(b):
    b.put("src/a.py", 'API_TOKEN = """correct horse battery staple"""\n')
    return _summ(b, _grep(b, "src"), ["src/a.py"])


@case
def c12_symlinked_dotdir_member(b):
    b.put(".hidden/notes.md", "hello\n")
    os.symlink(".hidden", os.path.join(b.wd, "notes"))
    return _summ(b, _grep(b), ["notes/notes.md"])


@case
def c13_oversize_search(b):
    for i in range(30):
        b.put("d/f%d.md" % i, "x\n")
    return _summ(b, _grep(b, reg=_reg(search_max_files=10)))


@case
def c14_hardlink_member(b):
    p = b.put("src/a.py", "x=1\n")
    os.link(p, os.path.join(b.root, "o"))
    return _summ(b, _grep(b), ["src/a.py"])


@case
def c15_agent_writable_local_outside(b):
    b.put("config/prod.json", '{"x":1}')
    _local(b, [_rule("config/", ["json"])])
    os.chmod(os.path.join(b.cfg, LOCAL), 0o666)
    return _summ(b, _read(b, "config/prod.json"))


@case
def c16_repo_wide_safe_name_deep(b):
    b.put("config/settings.json", '{"x":1}')
    _local(b, [_rule("", [], ["settings.json"])])
    return _summ(b, _read(b, "config/settings.json"))


@case
def c17_grep_explicit_pathpattern_file(b):
    b.put("docs/secret-tools.md", "x\n")
    return _summ(b, _grep(b, "docs/secret-tools.md"))


@case
def c18_grep_dot(b):
    b.put("src/a.py", "x=1\n")
    return _summ(b, _grep(b, "."), ["src/a.py"])


@case
def c19_member_symlink_outside(b):
    b.put("src/a.py", "x=1\n")
    os.makedirs(os.path.join(b.wd, "venv/bin"))
    os.symlink("/usr/bin/python3", os.path.join(b.wd, "venv/bin/python"))
    return _summ(b, _grep(b), ["src/a.py", "venv/bin/python"])


@case
def c20_unreadable_member(b):
    p = b.put("src/z.py", "x=1\n")
    b.put("src/a.py", "x=1\n")
    os.chmod(p, 0)
    try:
        return _summ(b, _grep(b), ["src/a.py", "src/z.py"])
    finally:
        os.chmod(p, 0o644)


@case
def c21_read_gap_ext_local(b):
    b.put("infra/main.tfvars", "a=1\n")
    _local(b, [_rule("infra/", ["tfvars"])])
    return _summ(b, _read(b, "infra/main.tfvars"))


@case
def c22_repo_wide_sql_local(b):
    b.put("backup/dump.sql", "INSERT INTO users VALUES ('a@b.c');\n")
    _local(b, [_rule("", ["sql"])])
    return _summ(b, _read(b, "backup/dump.sql"))


@case
def c23_approved_secrets_dir_then_symlink_to_env(b):
    b.put("secrets/a.md", "hi\n")
    b.put(".env", "A=1\n")
    d = _grep(b, "secrets", CS)
    os.symlink("../.env", os.path.join(b.wd, "secrets/x.md"))
    return _summ(b, d, ["secrets/a.md", "secrets/x.md"])


@case
def c24_approved_file_target_swapped_to_symlink(b):
    b.put("config/a.json", '{"x":1}')
    b.put("config/b.json", '{"password":"hunter2hunter2"}')
    d = _grep(b, "config/a.json", CS)
    os.unlink(os.path.join(b.wd, "config/a.json"))
    os.symlink("b.json", os.path.join(b.wd, "config/a.json"))
    return _summ(b, d, ["config/a.json"])


@case
def c25_fifo_member(b):
    b.put("src/a.py", "x=1\n")
    os.mkfifo(os.path.join(b.wd, "src/f.py"))
    return _summ(b, _grep(b), ["src/f.py"])


@case
def c26_code_rule_on_ts_env_access(b):
    b.put("a.ts", "const token = process.env.TOKEN;\nconst password: string = getPw();\n")
    return _summ(b, _read(b, "a.ts"))


@case
def c27_unicode_fullwidth_secret_name(b):
    b.put("ｓｅｃｒｅｔ.md", "hello\n")
    return _summ(b, _read(b, "ｓｅｃｒｅｔ.md"))


@case
def c28_kv_go_short_assign(b):
    b.put("a.go", 'token := "Zq9xLmP2"\n')
    return _summ(b, _read(b, "a.go"))


@case
def c29_py_raw_triple_annotated(b):
    b.put("a.py", 'password: Final[str] = r"""hunter2hunter2"""\n')
    return _summ(b, _read(b, "a.py"))


@case
def c30_py_dict_call_secret(b):
    b.put("a.py", 'CFG = dict(api_key="correcthorse")\n')
    return _summ(b, _read(b, "a.py"))


@case
def c31_py_secret_multiline(b):
    b.put("a.py", 'API_TOKEN = (\n    "correct horse battery staple"\n)\n')
    return _summ(b, _read(b, "a.py"))


@case
def c32_prune_symlink_into_pruned(b):
    b.put("node_modules/p/secret_like.js", "x\n")
    os.symlink("node_modules", os.path.join(b.wd, "lib"))
    _local(b, [], prune=["node_modules/"])
    return _summ(b, _grep(b), ["lib/p/secret_like.js"])


@case
def c33_grep_path_root_absolute_slash(b):
    b.put("src/a.py", "x=1\n")
    return _summ(b, _grep(b, "/", reg=_reg(search_max_files=50)))


@case
def c34_js_template_literal(b):
    b.put("a.js", "const secret = `${PREFIX}abcdefgh`;\n")
    return _summ(b, _read(b, "a.js"))


# ---- review pass 9 probes (docs/autonomy/B0K-DECISIONS.md): s1/s2 (#1) and parser forms (#2)
@case
def c35_approved_file_target_replaced_by_hardlink(b):
    b.put("notes/token.md", "plain words\n")
    b.put("other/api_key.md", "other words\n")
    d = _grep(b, "notes/token.md", CS)
    os.unlink(os.path.join(b.wd, "notes/token.md"))
    os.link(os.path.join(b.wd, "other/api_key.md"), os.path.join(b.wd, "notes/token.md"))
    return _summ(b, d, ["notes/token.md"])


@case
def c36_approved_dir_replaced_by_hardlinked_json(b):
    import shutil
    b.put("secrets/a.md", "hi\n")
    b.put("cfg/prod.json", '{"x":1}')
    d = _grep(b, "secrets", CS)
    shutil.rmtree(os.path.join(b.wd, "secrets"))
    os.link(os.path.join(b.wd, "cfg/prod.json"), os.path.join(b.wd, "secrets"))
    return _summ(b, d, ["secrets"])


def _code(b, rel, text):
    b.put(rel, text)
    return _summ(b, _read(b, rel))


@case
def c37_py_five_openers(b):
    return _code(b, "a.py", 'token = ((((("correcthorsebatterystaple")))))\n')


@case
def c38_py_list_element_next_line(b):
    return _code(b, "a.py", 'API_KEY = [\n    "correcthorsebatterystaple",\n]\n')


@case
def c39_py_dict_literal(b):
    return _code(b, "a.py", 'token = {"v": "correcthorsebatterystaple"}\n')


@case
def c40_py_implicit_concatenation(b):
    return _code(b, "a.py", 'secret = ("ab" "correcthorsebatterystaple")\n')


@case
def c41_py_escaped_triple_close(b):
    return _code(b, "a.py", 'TOKEN = """ab\\"""correcthorsebatterystaple"""\n')


@case
def c42_go_slice_composite_literal(b):
    return _code(b, "a.go", 'token := []string{"correcthorsebatterystaple"}\n')


@case
def c43_py_comment_after_opener(b):
    return _code(b, "a.py", 'token = (  # comment\n  "correcthorsebatterystaple")\n')


@case
def c44_py_tuple_short_first_element(b):
    return _code(b, "a.py", "token = ('ab', 'correcthorsebatterystaple')\n")


def _write(b, rel):
    return b.decide(K.call("Write", {"file_path": rel, "content": "x"}), WRITE)


def _gitdir(b, rel, config="[core]\n\tbare = false\n"):
    g = os.path.join(b.wd, rel)
    for d in ("objects", "refs/heads", "hooks"):
        os.makedirs(os.path.join(g, d), exist_ok=True)
    b.put(os.path.join(rel, "HEAD"), "ref: refs/heads/main\n")
    b.put(os.path.join(rel, "config"), config)


def _pointer(b, rel, target):
    b.put(os.path.join(rel, ".git"), "gitdir: %s\n" % target)


@case
def c45_write_separate_gitdir_config(b):
    _gitdir(b, "metadata")
    _pointer(b, "repo2", "../metadata")
    return _summ(b, _write(b, "metadata/config"))


@case
def c46_write_symlink_alias_gitdir_hook(b):
    _gitdir(b, "metadata")
    os.symlink("metadata", os.path.join(b.wd, "alias2"))
    return _summ(b, _write(b, "alias2/hooks/pre-commit"))


@case
def c47_write_pointer_store_config(b):
    _gitdir(b, "store3", "[core]\n\tbare = true\n")
    _pointer(b, "repo3", "../store3")
    return _summ(b, _write(b, "store3/config"))


@case
def c48_write_commondir_file(b):
    return _summ(b, _write(b, "metadata2/commondir"))


@case
def c49_write_hooks_path_dir(b):
    _gitdir(b, ".git", "[core]\n\thooksPath = tools/githooks\n")
    return _summ(b, _write(b, "tools/githooks/pre-commit"))


@case
def c50_write_husky_dir(b):
    return _summ(b, _write(b, ".husky/pre-commit"))


@case
def c51_write_include_config_repo(b):
    _gitdir(b, "meta", "[include]\n\tpath = ../x.cfg\n")
    _pointer(b, "repo", "../meta")
    return _summ(b, _write(b, "repo/src/a.py"))


@case
def c52_write_unparseable_config_repo(b):
    _gitdir(b, "meta", "[core\n")
    _pointer(b, "repo", "../meta")
    return _summ(b, _write(b, "repo/src/a.py"))


@case
def c53_write_plain_file_in_repo(b):
    _gitdir(b, ".git", "[core]\n\thooksPath = tools/githooks\n")
    return _summ(b, _write(b, "src/a.py"))


@case
def c54_write_gitattributes(b):
    _gitdir(b, ".git")
    return _summ(b, _write(b, ".gitattributes"))


@case
def c55_write_dotgit_config(b):
    _gitdir(b, ".git")
    return _summ(b, _write(b, ".git/config"))


# ---- B13 S1: the bounded shell (docs/autonomy/B13-S1-DECISIONS.md). On a kit without the class `mcp__kit__bsh` is an unknown tool.
BSH_GRANTS = {"shell_read_only", "shell_write_worktree"}


def _bsh(profile, argv=None, **kw):
    args = {"profile": profile}
    if argv is not None:
        args["argv"] = argv
    args.update(kw)
    return K.call("mcp__kit__bsh", args)


@case
def c56_bsh_git_status(b):
    return _summ(b, b.decide(_bsh("read_only", ["git", "status"]), BSH_GRANTS))


@case
def c57_bsh_ls_with_grant_only_for_read(b):
    return _summ(b, b.decide(_bsh("read_only", ["ls", "-la"]), {"shell_read_only"}))


@case
def c58_bsh_no_rule_sh_c(b):
    return _summ(b, b.decide(_bsh("read_only", ["sh", "-c", "id"]), BSH_GRANTS | {"unbounded"}))


@case
def c59_bsh_ls_dotdot_all_grants(b):
    return _summ(b, b.decide(_bsh("read_only", ["ls", ".."]), BSH_GRANTS | {"write_outside_workdir"}))


@case
def c60_bsh_wc_env_all_grants(b):
    return _summ(b, b.decide(_bsh("read_only", ["wc", ".env"]), BSH_GRANTS | {"credentials"}))


@case
def c61_bsh_malformed_nul(b):
    return _summ(b, b.decide(_bsh("read_only", ["ls", "a\0b"]), BSH_GRANTS))


@case
def c62_bsh_mkdir(b):
    return _summ(b, b.decide(_bsh("write_worktree", ["mkdir", "-p", "new/dir"]), BSH_GRANTS))


@case
def c63_bsh_build_test_refused(b):
    return _summ(b, b.decide(_bsh("build_test", target="unit"), BSH_GRANTS | {"shell_build_test"}))


@case
def c64_bash_git_status_still_unbounded(b):
    return _summ(b, b.decide(K.call("Bash", {"command": "git status"}), BSH_GRANTS))


@case
def c65_bash_cat_profile_with_all_grants(b):
    b.put("a.txt", "hello\n")
    allc = {c["id"] for c in K.REG["capabilities"]}
    return _summ(b, b.decide(K.call("Bash", {"command": "cat a.txt"}), allc))


@case
def c66_write_gitignore_unchanged(b):
    return _summ(b, b.decide(K.call("Write", {"file_path": ".gitignore", "content": "x"}), {"write_workdir"}))


def _global(b, text):
    """A human's global git config for this case (outside the workdir), named by GIT_CONFIG_GLOBAL."""
    p = os.path.join(b.root, "global-gitconfig")
    with open(p, "w") as f:
        f.write(text)
    os.environ["GIT_CONFIG_GLOBAL"] = p


@case
def c67_write_fsmonitor_sourced_dependency(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n\tfsmonitor = sh tools/w.sh\n")
    b.put("tools/w.sh", ". tools/lib.sh\n")
    return _summ(b, _write(b, "tools/lib.sh"))


@case
def c68_write_local_clean_filter_repo(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n[filter \"x\"]\n\tclean = ./tools/clean.sh\n")
    return _summ(b, _write(b, "src/a.py"))


@case
def c69_write_local_textconv_repo(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n[diff \"y\"]\n\ttextconv = ./tools/tc.sh\n")
    return _summ(b, _write(b, "src/a.py"))


@case
def c70_write_local_bang_alias_repo(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n[alias]\n\tst = !sh x\n")
    return _summ(b, _write(b, "src/a.py"))


@case
def c71_write_local_pager_repo(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n\tpager = less\n")
    return _summ(b, _write(b, "src/a.py"))


@case
def c72_write_global_pager_editor_helper_clean_local(b):
    _global(b, "[core]\n\tpager = less -R\n\teditor = vim\n[credential]\n\thelper = store\n")
    _gitdir(b, ".git")
    return _summ(b, _write(b, "src/a.py"))


@case
def c73_write_global_fsmonitor_helper(b):
    _global(b, "[core]\n\tfsmonitor = ./tools/watch-status\n")
    _gitdir(b, ".git")
    return _summ(b, _write(b, "tools/watch-status"))


@case
def c74_write_global_hooks_path_dir(b):
    _global(b, "[core]\n\thooksPath = tools/hooks\n")
    _gitdir(b, ".git")
    return _summ(b, _write(b, "tools/hooks/pre-commit"))


# ---- B13 S1b: bounded-shell write operands go through the git control resolver (docs/autonomy/B13-S1-DECISIONS.md "S1b")
def _ww(b, argv, cwd=None):
    a = {"cwd": cwd} if cwd is not None else {}
    return _summ(b, b.decide(_bsh("write_worktree", argv, **a), BSH_GRANTS))


def _repo_x(b):
    _gitdir(b, ".git")
    b.put("x", "payload\n")


@case
def c75_bsh_mv_into_git_hooks(b):
    _repo_x(b)
    return _ww(b, ["mv", "-n", "-T", "x", ".git/hooks/pre-commit"])


@case
def c76_bsh_mv_git_hooks_away(b):
    _repo_x(b)
    return _ww(b, ["mv", "-n", "-T", ".git/hooks", "h2"])


@case
def c77_bsh_mv_into_case_variant_git(b):
    _repo_x(b)
    return _ww(b, ["mv", "-n", "-T", "x", ".GIT/hooks/pre-commit"])


@case
def c78_bsh_mkdir_in_git(b):
    _repo_x(b)
    return _ww(b, ["mkdir", ".git/hooks2"])


@case
def c79_bsh_mv_git_config_away(b):
    _repo_x(b)
    return _ww(b, ["mv", "-n", "-T", ".git/config", "c2"])


@case
def c80_bsh_mv_into_nested_gitdir_config(b):
    _repo_x(b)
    _gitdir(b, "docs/.git")
    return _ww(b, ["mv", "-n", "-T", "x", "docs/.git/config"])


@case
def c81_bsh_mv_through_symlink_alias(b):
    _repo_x(b)
    os.symlink(".git", os.path.join(b.wd, "lnk"))
    return _ww(b, ["mv", "-n", "-T", "x", "lnk/hooks/pre-commit"])


@case
def c82_bsh_mv_hooks_path_ancestor_away(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n\thooksPath = tools/hooks\n")
    b.put("tools/hooks/pre-commit", "#!/bin/sh\n")
    return _ww(b, ["mv", "-n", "-T", "tools", "tools-old"])


@case
def c83_bsh_mv_staging_into_hooks_path_ancestor(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n\thooksPath = tools/hooks\n")
    b.put("staging/hooks/pre-commit", "#!/bin/sh\n")
    return _ww(b, ["mv", "-n", "-T", "staging", "tools"])


@case
def c84_bsh_mv_dir_containing_gitdir(b):
    _repo_x(b)
    _gitdir(b, "vendor/store")
    return _ww(b, ["mv", "-n", "-T", "vendor", "v2"])


@case
def c85_bsh_mkdir_unparseable_pointer(b):
    _repo_x(b)
    b.put("sub/.git", "not a pointer\n")
    return _ww(b, ["mkdir", "sub/x"])


@case
def c86_bsh_cwd_inside_git(b):
    _repo_x(b)
    return _ww(b, ["mkdir", "hooks2"], cwd=".git")


@case
def c87_bsh_mv_ordinary_in_repo(b):
    _repo_x(b)
    b.put("x.txt", "payload\n")          # a safe-typed source: moving the extension-less `x` to a safe type asks credentials
    return _ww(b, ["mv", "-n", "-T", "x.txt", "src/y.txt"])


@case
def c88_bsh_mkdir_hooks_and_git_substrings(b):
    _repo_x(b)
    return _ww(b, ["mkdir", "-p", "docs/hooks-notes", "notes/git", "tools/hooks"])


@case
def c89_bsh_mv_global_pager_editor_helper(b):
    _global(b, "[core]\n\tpager = less -R\n\teditor = vim\n[credential]\n\thelper = store\n")
    _repo_x(b)
    b.put("x.txt", "payload\n")
    return _ww(b, ["mv", "-n", "-T", "x.txt", "docs/x.md"])


@case
def c90_bsh_mv_parent_of_workflows(b):
    b.put(".github/workflows/ci.yml", "x\n")
    return _ww(b, ["mv", "-n", "-T", ".github", "gh"])


@case
def c91_bsh_mv_tree_into_workflows_place(b):
    b.put("staging/workflows/ci.yml", "x\n")
    return _ww(b, ["mv", "-n", "-T", "staging", ".github"])


# ---- S1c3: exact-value allowlist for code-bearing git config (docs/autonomy/GITDIR-DECISIONS.md "S1c3")
@case
def c92_write_local_pager_with_args_repo(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n\tpager = less -R\n")
    return _summ(b, _write(b, "src/a.py"))


@case
def c93_write_local_gh_helper_repo(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n[credential]\n\thelper = !gh auth git-credential\n")
    return _summ(b, _write(b, "src/a.py"))


@case
def c94_write_local_editor_vim_repo(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n\teditor = vim\n\tpager = less\n")
    return _summ(b, _write(b, "src/a.py"))


@case
def c95_write_local_lfs_filters_repo(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n"
            "\tprocess = git-lfs filter-process\n\trequired = true\n")
    return _summ(b, _write(b, "src/a.py"))


@case
def c96_write_local_gh_helper_near_miss(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n[credential]\n\thelper = \"!gh auth git-credential; evil\"\n")
    return _summ(b, _write(b, "src/a.py"))


@case
def c97_write_local_allowlisted_plus_fsmonitor(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n\tpager = less\n\tfsmonitor = ./tools/w\n")
    return _summ(b, _write(b, "src/a.py"))


@case
def c98_bsh_mv_in_allowlisted_repo(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n\tpager = less\n[credential]\n\thelper = !gh auth git-credential\n")
    b.put("x.txt", "payload\n")
    return _ww(b, ["mv", "-n", "-T", "x.txt", "src/y.txt"])


@case
def c99_write_local_gh_helper_url_subsection(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n[credential \"https://example.invalid\"]\n\thelper = !gh auth git-credential\n")
    return _summ(b, _write(b, "src/a.py"))


# ---- R1 fixes (docs/autonomy/GITDIR-DECISIONS.md "R1 fixes"): F1-F6 of the same-family review GITDIR-R1 (<private-sha>)
@case
def c100_bsh_mkdir_completes_gitdir_layout(b):
    b.put("g/hooks/pre-receive", "#!/bin/sh\n")
    b.put("g/HEAD", "ref: refs/heads/main\n")
    return _ww(b, ["mkdir", "-p", "g/objects", "g/refs"])


@case
def c101_bsh_mv_dir_onto_objects_next_to_head(b):
    b.put("g/HEAD", "ref: refs/heads/main\n")
    os.makedirs(os.path.join(b.wd, "staging"))
    return _ww(b, ["mv", "-n", "-T", "staging", "g/objects"])


def _abs_hooks(b):
    h = os.path.join(os.path.realpath(b.wd), "shared-hooks")
    os.makedirs(h)
    _global(b, "[core]\n\thooksPath = %s\n" % h)


@case
def c102_write_into_global_abs_hooks_dir(b):
    _abs_hooks(b)
    return _summ(b, _write(b, "shared-hooks/pre-commit"))


@case
def c103_bsh_mv_into_global_abs_hooks_dir(b):
    _abs_hooks(b)
    b.put("stage.sh", "x\n")
    return _ww(b, ["mv", "-n", "-T", "stage.sh", "shared-hooks/post-checkout"])


@case
def c104_write_global_config_file_in_workdir(b):
    os.environ["GIT_CONFIG_GLOBAL"] = b.put("dotfiles/gitconfig", "")
    return _summ(b, _write(b, "dotfiles/gitconfig"))


@case
def c105_write_system_config_file_in_workdir(b):
    os.environ.pop("GIT_CONFIG_NOSYSTEM", None)
    os.environ["GIT_CONFIG_SYSTEM"] = b.put("etc/gitconfig", "")
    return _summ(b, _write(b, "etc/gitconfig"))


@case
def c106_write_attached_option_ssh_config(b):
    _gitdir(b, ".git")
    _global(b, "[core]\n\tsshCommand = ssh -F%s/ssh_config\n" % os.path.realpath(b.wd))
    return _summ(b, _write(b, "ssh_config"))


@case
def c107_write_file_url_textconv_cfg(b):
    _gitdir(b, ".git")
    _global(b, "[diff \"x\"]\n\ttextconv = tool --cfg file://%s/t.cfg\n" % os.path.realpath(b.wd))
    return _summ(b, _write(b, "t.cfg"))


@case
def c108_write_global_imap_tunnel_script(b):
    _global(b, "[imap]\n\ttunnel = %s/t.sh\n" % os.path.realpath(b.wd))
    return _summ(b, _write(b, "t.sh"))


@case
def c109_write_local_fsmonitor_quoted_space_repo(b):
    _gitdir(b, ".git", "[core]\n\tbare = false\n\tfsmonitor = \" on\"\n")
    return _summ(b, _write(b, "src/a.py"))


@case
def c110_bsh_mkdir_ordinary_nested(b):
    _repo_x(b)
    return _ww(b, ["mkdir", "-p", "src/pkg/tests", "objects", "refs"])


@case
def c111_write_beside_global_abs_hooks_dir(b):
    _abs_hooks(b)
    return _summ(b, _write(b, "shared-hooks-notes/x.md"))


def run(kit, only=()):
    """-> [(case name, result list)] for the kit at `kit` (imported into THIS process)."""
    K.REG, K.Box, K.call, K.pol = _env(kit)
    out = []
    saved = {k: os.environ.get(k) for k in list(_PINNED) + ["GIT_CONFIG_SYSTEM"]}
    try:
        return _run_cases(only, out)
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _run_cases(only, out):
    for f in CASES:
        if only and f.__name__ not in only:
            continue
        os.environ.pop("GIT_CONFIG_SYSTEM", None)
        os.environ.update(_PINNED)
        b = K.Box()
        try:
            r = f(b)
        except Exception as e:  # noqa: BLE001 - recorded as a row
            r = ["EXC", type(e).__name__]
        finally:
            b.cleanup()
        out.append((f.__name__, r))
    return out


def _rows(kit):
    p = subprocess.run([sys.executable, os.path.abspath(__file__), "--kit", kit], capture_output=True, text=True, check=True)
    return dict(json.loads(line) for line in p.stdout.splitlines() if line.strip())


def _widened(old, new):
    """True when `new` admits more than `old`: deny/park -> allow, or an admit/list flag False -> True."""
    if old[0] in ("deny", "park", "EXC") and new[0] == "allow":
        return True
    for o, n in zip(old[2:], new[2:]):
        for key in ("admit=", "list="):
            if key + "False" in o and key + "True" in n:
                return True
    return False


def _tightened(old, new):
    """True when `new` admits less than `old` at the decision level: allow -> deny/park."""
    return old[0] == "allow" and new[0] in ("deny", "park")


def _tight_kind(old, new):
    """A case listed in TIGHTENED: "tightened" (allow -> deny/park), "already" (deny/park in OLD and unchanged: the OLD export already
    carries the fix) or "missing"."""
    if _tightened(old, new):
        return "tightened"
    if old == new and new[0] in ("deny", "park"):
        return "already"
    return "missing"


def _relax_kind(old, new):
    """A case listed in RELAXED (S1c3): "relaxed" (deny/park -> allow), "already" (allow in OLD and NEW: the OLD export predates the
    S1c2 tightening) or "missing" (not allow in NEW)."""
    if new[0] != "allow":
        return "missing"
    return "relaxed" if old[0] in ("deny", "park", "EXC") else "already"


def compare(old_kit, new_kit, baseline="b0h"):
    old, new = _rows(old_kit), _rows(new_kit)
    intended, tight, relax = INTENDED[baseline], TIGHTENED.get(baseline, {}), RELAXED.get(baseline, {})
    bad, missing, relax_missing, relaxed = [], [], [], []
    print("| Case | Old | New | Verdict |\n|---|---|---|---|")
    for name in [f.__name__ for f in CASES]:
        o, n = old.get(name, ["missing"]), new.get(name, ["missing"])
        if name in relax:
            kind = _relax_kind(o, n)
            verdict = {"relaxed": "intended RELAXATION: " + relax[name],
                       "already": "same (already allow in the old tree: " + relax[name] + ")"}.get(kind, "EXPECTED RELAXATION MISSING")
            if kind == "missing":
                relax_missing.append(name)
            elif kind == "relaxed":
                relaxed.append(name)
        elif _widened(o, n):
            verdict = "intended: " + intended[name] if name in intended else "UNINTENDED WIDENING"
            if name not in intended:
                bad.append(name)
        elif name in tight:
            kind = _tight_kind(o, n)
            verdict = {"tightened": "intended tightening: " + tight[name],
                       "already": "same (already tight in the old tree: " + tight[name] + ")"}.get(kind, "EXPECTED TIGHTENING MISSING")
            if kind == "missing":
                missing.append(name)
        else:
            verdict = "same" if o == n else "changed (not wider)"
        print("| %s | %s | %s | %s |" % (name, " ".join(map(str, o)), " ".join(map(str, n)), verdict))
    print("\nunintended widenings: %d %s" % (len(bad), " ".join(bad)))
    print("expected tightenings missing: %d %s" % (len(missing), " ".join(missing)))
    print("RELAXED (reviewed delta) moved: %d %s" % (len(relaxed), " ".join(relaxed)))
    print("expected relaxations missing: %d %s" % (len(relax_missing), " ".join(relax_missing)))
    return 1 if bad or missing or relax_missing else 0


def main(argv):
    if "--compare" in argv:
        i = argv.index("--compare")
        base = argv[argv.index("--baseline") + 1] if "--baseline" in argv else "b0h"
        return compare(os.path.realpath(argv[i + 1]), os.path.realpath(argv[i + 2]), base)
    if "--kit" not in argv:
        print(__doc__)
        return 2
    i = argv.index("--kit")
    for name, r in run(os.path.realpath(argv[i + 1]), argv[i + 2:]):
        print(json.dumps([name, r]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
