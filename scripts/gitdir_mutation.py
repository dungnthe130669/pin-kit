#!/usr/bin/env python3
"""Mutation run for the git control-path resolver and its wiring into confine() (docs/autonomy/GITDIR-DECISIONS.md "Mutation
results"). Same mechanics as scripts/h1_mutation.py: each mutant is a list of textual changes (each old text must occur exactly once,
else BADPATCH), applied together to a fresh copy of the kit at --src (default: this checkout; tracked + untracked files, no .git) under a
temp dir; the modules in MODS run on the copy. KILLED when a non-documentation test fails (or the run times out), SURVIVED when
everything passes. Synthetic only: no network, nothing outside the temp dir is written.

Usage: scripts/gitdir_mutation.py [--src DIR] [--jobs N] [ID ...]      (no ID: every mutant)"""
import os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

D, P = "core/gitdir.py", "core/autonomy_policy.py"
_WIRE = "or gitdir.control_reason(both, budget.check, allowed, allowlist=git_allowlist(reg))"
M = {
    # wiring (confine, op write)
    "w01_wiring_removed": [(P, _WIRE, "or False")],
    "w02_lexical_view_only": [(P, _WIRE, "or gitdir.control_reason((lex,), budget.check, allowed, allowlist=git_allowlist(reg))")],
    "w03_real_view_only": [(P, _WIRE, "or gitdir.control_reason((real,), budget.check, allowed, allowlist=git_allowlist(reg))")],
    "w04_budget_not_passed": [(P, _WIRE, "or gitdir.control_reason(both, None, allowed, allowlist=git_allowlist(reg))")],
    "w05_writable_not_passed": [(P, _WIRE, "or gitdir.control_reason(both, budget.check, allowlist=git_allowlist(reg))")],
    # name rules
    "n01_pointer_names_dropped": [(D, '    if parts and _fold(parts[-1]) in POINTER_NAMES:\n        return "pointer_name"\n', "")],
    "n02_hook_dir_names_dropped": [(D, '    if any(x in HOOK_DIR_NAMES for x in folded[:-1]):\n        return "hook_dir_name"\n', "")],
    "n03_dotgit_dropped": [(D, '    if ".git" in folded:\n        return "dotgit"\n', "")],
    "n04_names_not_folded": [(D, "    folded = [_fold(x) for x in parts]", "    folded = list(parts)"),
                             (D, "    if parts and _fold(parts[-1]) in POINTER_NAMES:", "    if parts and parts[-1] in POINTER_NAMES:")],
    # gitdir by content
    "c01_three_markers_needed": [(D, '    return "HEAD" in present and len(present) >= 2', '    return "HEAD" in present and len(present) >= 3')],
    "c02_head_not_required": [(D, '    return "HEAD" in present and len(present) >= 2', "    return len(present) >= 2")],
    "c03_would_be_child_ignored": [(D, "    for child, child_is_dir in extras:\n        canon", "    for child, child_is_dir in []:\n        canon")],
    "c04_child_type_ignored": [(D, "        if canon is not None and (child_is_dir is None or _MARKERS[canon] == child_is_dir):", "        if canon is not None:")],
    "c05_marker_type_ignored": [(D, "        if st is not None and stat.S_ISDIR(st.st_mode) == isdir:", "        if st is not None:")],
    "c06_child_not_folded": [(D, "        canon = _FOLDED_MARKERS.get(_fold(child))", "        canon = _FOLDED_MARKERS.get(child)")],
    # enclosing repositories
    "r01_pointer_file_not_followed": [(D, "        return os.path.realpath(os.path.join(a, read_pointer(dotgit)))", "        return None")],
    "r02_repo_gitdir_dropped": [(D, '        if _within_any(path, gd):\n            return "repo_gitdir"\n', "")],
    "r03_commondir_not_read": [(D, "    if _lstat(cf) is not None:", "    if False:")],
    "r04_repo_commondir_dropped": [(D, '        if _within_any(path, r["commondir"]):\n            return "repo_commondir"\n', "")],
    "r05_dangling_dotgit_raises": [(D, "        return None                                    # dangling symlink",
                                    '        raise GitdirError("dangling")                  # dangling symlink')],
    "r06_special_dotgit_accepted": [(D, '    raise GitdirError("a .git entry is neither a directory nor a pointer file")', "    return None")],
    "r07_fail_reason_ignored": [(D, '        if r["fail"]:\n            return r["fail"]\n', "")],
    # config semantics
    "s01_include_not_fail_closed": [(D, '            res["fail"] = "fail_closed:include"', "            pass")],
    "s02_worktree_config_not_fail_closed": [(D, '            res["fail"] = "fail_closed:worktree_config"', "            pass")],
    "s03_hooks_path_ignored": [(D, '            hooks = "" if value is None else value', "            pass")],
    "s04_hooks_path_relative_to_gitdir": [(D, '        res["hooks"] = [os.path.realpath(os.path.join(t, hooks)) for t in tops]',
                                           '        res["hooks"] = [os.path.realpath(os.path.join(gitdir, hooks))]')],
    "s05_first_hooks_path_wins": [(D, '            hooks = "" if value is None else value',
                                   '            hooks = hooks if hooks is not None else ("" if value is None else value)')],
    "s06_home_hooks_path_accepted": [(D, '        if not hooks or hooks.startswith("~"):', "        if not hooks:")],
    "s07_core_worktree_ignored": [(D, "                tops.append(os.path.realpath(os.path.join(gitdir, value)))", "                pass")],
    "s12_hooks_compare_not_folded": [(D, "    return _within(p, root) or _within(_fold(p), _fold(root))", "    return _within(p, root)")],
    # parser and bounds
    "p01_unterminated_quote_accepted": [(D, '            if quote:\n                bad("unterminated quote")\n', "")],
    "p02_bad_escape_accepted": [(D, '                    if e not in \'ntb\\\\"\':\n                        bad("bad escape")\n', "")],
    "p03_key_before_section_accepted": [(D, '            if section is None:\n                bad("key before any section")\n',
                                         '            if section is None:\n                section = ""\n')],
    "p04_comment_inside_quotes": [(D, '                if ch in "#;" and not quote:', '                if ch in "#;":')],
    "p05_subsection_lowercased": [(D, '            section, sub = name.lower(), "".join(buf)', '            section, sub = name.lower(), "".join(buf).lower()')],
    "b01_size_cap_removed": [(D, "    if len(data) > limit:", "    if False:")],
    "b02_depth_cap_removed": [(D, "    if len(parts) > MAX_DEPTH:\n        raise GitdirError(\"path deeper than %d components\" % MAX_DEPTH)\n    if parts",
                               "    if False:\n        raise GitdirError(\"path deeper than %d components\" % MAX_DEPTH)\n    if parts")],
    "b03_budget_not_called": [(D, "        check()\n        a = \"/\" + \"/\".join(parts[:i])           # trunc-ok: the ancestor at depth i, not a truncation of data\n        child",
                               "        a = \"/\" + \"/\".join(parts[:i])           # trunc-ok: the ancestor at depth i, not a truncation of data\n        child")],
    # ---- S1c2 G4: system/global config by resolution, local code-bearing keys (GITDIR-DECISIONS.md "S1c2")
    "g01_local_code_keys_ignored": [(D, '                res["fail"] = res["fail"] or "fail_closed:local_code_key"     # G4 (e): the agent-writable scope', "                pass")],
    "g02_local_empty_value_flags": [(D, "            if k is not None and (k != _P or value is None or value.strip()):", "            if k is not None:")],
    "g03_global_config_not_read": [(D, "    for _scope, p in scope_files(env):", "    for _scope, p in []:")],
    "g04_nosystem_ignored": [(D, "    if nos is None or _bool(nos) is not True:", "    if True:")],
    "g05_global_env_does_not_replace": [(D, '        out.append(("global", glob))\n        return out\n', '        out.append(("global", glob))\n')],
    "g06_xdg_ignored": [(D, "    if xdg:\n", "    if False:\n")],
    "g07_global_unknown_key_resolved": [(D, "            if k != _P:\n                g[\"fail\"]", "            if k == \"shell\":\n                g[\"fail\"]")],
    "g08_global_shell_kind_resolved": [(D, "            if k != _P:\n                g[\"fail\"]", "            if k == \"unknown\":\n                g[\"fail\"]")],
    "g09_global_include_allowed": [(D, '                g["fail"] = g["fail"] or "fail_closed:include"\n', "")],
    "g10_global_unresolved_allowed": [(D, '                g["fail"] = g["fail"] or "fail_closed:global_unresolved_value"', "                pass")],
    "g11_cwd_relative_resolved_at_top": [(D, '                    g["fail"] = g["fail"] or "fail_closed:global_cwd_relative"', '                    g["rel"].append(path)')],
    "g12_top_relative_flags": [(D, "                elif (section, key) in TOP_RUN:", "                elif False:")],
    "g13_global_flag_not_applied": [(D, '    res["fail"] = res["fail"] or g["fail"]', '    res["fail"] = res["fail"]')],
    "g14_shell_meta_not_checked": [(D, "    if any(c in _META for c in v):\n        return None\n", "")],
    "g15_interpreter_script_not_followed": [(D, "    if is_interp:\n        i = 0", "    if False:\n        i = 0")],
    "g16_inline_interpreter_code_allowed": [(D, "        if not _interp_opts_ok(base, rest[:i]):     # trunc-ok: the interpreter's options, not a truncation of data\n            return None\n", "")],
    "g17_wrappers_not_unwrapped": [(D, "    if base in _WRAPPERS:\n        while", "    if False:\n        while")],
    "g18_tilde_user_expanded": [(D, '        if not (w == "~" or w.startswith("~/")) or home is None:', "        if home is None:")],
    "g19_sourced_scripts_not_scanned": [(D, "        refs = _script_refs(text)", "        refs = []")],
    "g20_scan_one_level": [(D, "        if p in seen or d >= SOURCE_DEPTH:", "        if p in seen or d >= 1:")],
    "g21_dynamic_reference_allowed": [(D, '                if dyn or any(c in t for c in "*?["):\n                    return None\n', "")],
    "g22_script_dir_reference_dropped": [(D, " + [os.path.join(os.path.dirname(p), pw[1])]", "")],
    "g23_script_budget_removed": [(D, "        if g[\"scanned\"] > MAX_SCRIPTS or st.st_size > MAX_SCRIPT_BYTES:", "        if False:")],
    "g24_global_hooks_path_ignored": [(D, '    elif g["hooks"] is not None:', "    elif False:")],
    "g25_global_home_hooks_not_expanded": [(D, '            hooks = g["home"] + hooks[1:] if (hooks == "~" or hooks.startswith("~/")) and g["home"] is not None else ""',
                                            '            hooks = ""')],
    "g26_global_hooks_override_local": [(D, '    if hooks is not None:\n        if not hooks or hooks.startswith("~"):\n            res["fail"] = res["fail"] or "fail_closed:hooks_path"\n            hooks = None\n    elif g["hooks"] is not None:',
                                         '    if hooks is not None:\n        if not hooks or hooks.startswith("~"):\n            res["fail"] = res["fail"] or "fail_closed:hooks_path"\n            hooks = None\n    if g["hooks"] is not None:')],
    "g27_absolute_resources_only_in_repos": [(D, '    if any(_within_any(path, p) for p in g["abs_res"]):\n        return "config_program"\n    return None', "    return None")],
    "g28_absolute_program_not_scanned": [(D, '    r = _scan(absolute, [], g, g["abs_res"], check)', "    r = None")],
    "g29_catch_all_suffix_dropped": [(D, '        if key.endswith(_CATCH_ALL) and key != "hookspath":', "        if False:")],
    "g30_unknown_keys_not_code": [(D, "        elif not coded:\n            return None", "        else:\n            return None")],
    "g31_boolean_fsmonitor_flags": [(D, "        return None if _bool(value) is not None else _P", "        return _P")],
    "g32_ext_subsection_ignored": [(D, ' or (section == "url" and sub.lower().startswith("ext::"))', "")],
    # ---- S1c2 G5: dir_mutation_reason (two-way intersection, descendant walk)
    "d01_contains_check_removed": [(D, '                if _within_any(root, f):\n                    return "dir_contains:" + kind', '                if False:\n                    return "dir_contains:" + kind')],
    "d02_contains_check_one_way": [(D, '                if _within_any(root, f):\n                    return "dir_contains:" + kind', '                if _within_any(f, root):\n                    return "dir_contains:" + kind')],
    "d03_configured_form_dropped": [(D, '        res["hooks_cfg"] = [os.path.normpath(os.path.join(t, hooks)) for t in tops + ([lex_top] if lex_top else [])]', '        res["hooks_cfg"] = []')],
    "d04_parent_real_form_dropped": [(D, "        forms = [lex, os.path.join(os.path.realpath(os.path.dirname(lex)), os.path.basename(lex))]", "        forms = [lex]")],
    "d05_descendant_walk_removed": [(D, "            r = _walk(f, check, walk_max)", "            r = None")],
    "d06_walk_follows_symlinks": [(D, "            est = _lstat(os.path.join(d, name))", "            est = _stat(os.path.join(d, name))")],
    "d07_walk_budget_removed": [(D, "            if n > limit:", "            if False:")],
    "d08_walk_dotgit_name_dropped": [(D, '            if fn == ".git":\n                return "dotgit"\n', "")],
    "d09_walk_hook_dir_names_dropped": [(D, '                if fn in HOOK_DIR_NAMES:\n                    return "hook_dir_name"\n', "")],
    "d10_global_absolute_roots_dropped": [(D, '    roots = [("config_program", p) for p in g["abs_res"]]', "    roots = []")],
    "d11_inside_check_dropped": [(D, "        for f in forms:\n            r = _reason(f, check, g, idx)\n            if r:\n                return r\n", "")],
    "d12_walk_layout_dropped": [(D, '        if _looks_gitdir(d, ()):\n            return "gitdir"\n', "")],
    "d13_roots_budget_not_called": [(D, "        check()\n        a = \"/\" + \"/\".join(parts[:i])           # trunc-ok: the ancestor at depth i, not a truncation of data\n        gd",
                                     "        a = \"/\" + \"/\".join(parts[:i])           # trunc-ok: the ancestor at depth i, not a truncation of data\n        gd")],
    # ---- S1c3: exact-value allowlist (GITDIR-DECISIONS.md "S1c3")
    "a01_local_allowlist_ignored": [(D, "            if k == _P and allowlisted(g.get(\"allow\"), section, sub, key, value):\n                continue",
                                     "            if False:\n                continue")],
    "a02_global_allowlist_ignored": [(D, '            if allowlisted(g["allow"], section, sub, key, value):\n                continue',
                                      "            if False:\n                continue")],
    "a03_prefix_match": [(D, "    return bool(allow) and value is not None and (section, sub, key, value) in allow",
                          "    return bool(allow) and value is not None and any(a[:3] == (section, sub, key) and value.startswith(a[3]) for a in allow)")],
    "a04_value_trimmed": [(D, "    return bool(allow) and value is not None and (section, sub, key, value) in allow",
                           "    return bool(allow) and value is not None and (section, sub, key, value.strip()) in allow")],
    "a05_subsection_folded": [(D, "    return bool(allow) and value is not None and (section, sub, key, value) in allow",
                               "    return bool(allow) and value is not None and any(a[0] == section and (a[1] or '').lower() == (sub or '').lower() and a[2:] == (key, value) for a in allow)")],
    "a06_subsection_ignored": [(D, "    return bool(allow) and value is not None and (section, sub, key, value) in allow",
                                "    return bool(allow) and value is not None and any(a[0] == section and a[2:] == (key, value) for a in allow)")],
    "a07_value_case_folded": [(D, "    return bool(allow) and value is not None and (section, sub, key, value) in allow",
                               "    return bool(allow) and value is not None and any(a[:3] == (section, sub, key) and a[3].lower() == value.lower() for a in allow)")],
    "a08_key_only_match": [(D, "    return bool(allow) and value is not None and (section, sub, key, value) in allow",
                            "    return bool(allow) and value is not None and any(a[:3] == (section, sub, key) for a in allow)")],
    "a09_allowlisted_value_resets_flag": [(D, "            if k == _P and allowlisted(g.get(\"allow\"), section, sub, key, value):\n                continue",
                                           "            if k == _P and allowlisted(g.get(\"allow\"), section, sub, key, value):\n                res[\"fail\"] = None\n                continue")],
    "a10_confine_allowlist_not_passed": [(P, _WIRE, "or gitdir.control_reason(both, budget.check, allowed)")],
    "a11_bsh_allowlist_not_passed": [(P, "    gal = git_allowlist(reg)  ", "    gal = None  ")],
    "a12_bsh_dmr_allowlist_not_passed": [(P, "budget.check, allowed, allowlist=gal, created=created)):", "budget.check, allowed, created=created)):")],
    "a13_validator_not_called": [(P, '        errs += gitdir.allowlist_errors(reg["git_config_allowlist"])', "        pass")],
    "a14_compile_does_not_validate": [(D, '    if allowlist_errors(entries):\n        raise GitdirError("invalid git_config_allowlist")\n', "")],
    "a15_interpreter_and_wrapper_check_dropped": [(D, ' or _interp(prog)[0] or prog.lower() in _WRAPPERS:', ":")],
    "a16_entry_budget_removed": [(D, "    if len(entries) > ALLOW_MAX_ENTRIES:", "    if False:")],
    "a17_value_budget_removed": [(D, "and 0 < len(vals) <= ALLOW_MAX_VALUES and", "and 0 < len(vals) and")],
    "a18_duplicate_entry_accepted": [(D, "        if (sec, sub, key) in seen:", "        if False:")],
    "a19_refused_sections_dropped": [(D, '_ALLOW_REFUSED_SECTIONS = frozenset({"include", "includeif", "extensions", "alias", "pager"})',
                                      '_ALLOW_REFUSED_SECTIONS = frozenset({"include", "includeif", "extensions"})')],
    "a20_allow_not_kept_for_repos": [(D, '"scanned": 0, "allow": frozenset(allowlist or ()),', '"scanned": 0, "allow": frozenset(),')],
    "a21_whitespace_edges_accepted": [(D, "len(v) <= ALLOW_MAX_VALUE_CHARS and v == v.strip() and \"  \" not in v)", "len(v) <= ALLOW_MAX_VALUE_CHARS)")],
    # ---- R1 fixes (GITDIR-DECISIONS.md "R1 fixes"): F1 created set
    "m02_created_siblings_ignored": [(D, "        extras = list(by_parent.get(_fold(a), ()))", "        extras = []")],
    "m03_either_kind_not_matched": [(D, "(child_is_dir is None or _MARKERS[canon] == child_is_dir)", "(_MARKERS[canon] == child_is_dir)")],
    "m04_conflicting_kinds_first_wins": [(D, "        kinds[k] = e[1] if kinds.get(k, e[1]) == e[1] else None", "        kinds[k] = kinds.get(k, e[1])")],
    "m05_created_not_validated": [(D, "            raise GitdirError(\"created entries must be (absolute path, True/False/None)\")", "            continue")],
    "m06_bsh_created_not_passed": [(P, "    created = _bsh_created(m, cwd_lex, cwd_real)", "    created = ()")],
    "m07_bsh_mkdir_ancestors_dropped": [(P, "                f = os.path.dirname(f)", "                break")],
    "m08_bsh_mv_dst_always_file": [(P, "        kind = None if st is None or stat.S_ISLNK(st.st_mode) else stat.S_ISDIR(st.st_mode)", "        kind = False")],
    "m09_bsh_mv_symlink_as_lstat_type": [(P, "        kind = None if st is None or stat.S_ISLNK(st.st_mode) else stat.S_ISDIR(st.st_mode)",
                                          "        kind = None if st is None else stat.S_ISDIR(st.st_mode)")],
    "m10_bsh_mkdir_operands_not_created": [(P, "    for p in m[\"operands\"]:\n        for f in forms(p):", "    for p in []:\n        for f in forms(p):")],
    # F2 absolute system/global hooks dir
    "m11_abs_hooks_not_checked": [(D, '    if any(_within_any(path, h) for h in g["abs_hooks"]):\n        return "hooks_path"', '    if False:\n        return "hooks_path"')],
    "m12_abs_hooks_home_not_expanded": [(D, '        h = g["home"] + h[1:]\n    if h and h.startswith("/"):', '        pass\n    if h and h.startswith("/"):')],
    "m13_abs_hooks_real_form_dropped": [(D, '        g["abs_hooks"] = list(dict.fromkeys(_forms(h)))', '        g["abs_hooks"] = [os.path.normpath(h)]')],
    "m14_roots_abs_hooks_dropped": [(D, '    roots.extend(("hooks_path", x) for x in g["abs_hooks"])', "    pass")],
    # F3 config files
    "m15_config_files_not_checked": [(D, '    if any(_within_any(path, f) for f in g["config_files"]):\n        return "config_file"', '    if False:\n        return "config_file"')],
    "m16_config_file_real_form_dropped": [(D, "    return list(dict.fromkeys((os.path.normpath(os.path.abspath(p)), os.path.realpath(p))))",
                                           "    return [os.path.normpath(os.path.abspath(p))]")],
    "m17_config_file_lexical_form_dropped": [(D, "    return list(dict.fromkeys((os.path.normpath(os.path.abspath(p)), os.path.realpath(p))))",
                                              "    return [os.path.realpath(p)]")],
    "m18_roots_config_files_dropped": [(D, '    roots.extend(("config_file", x) for x in g["config_files"])', "    pass")],
    "m19_missing_config_files_skipped": [(D, '    if not p or "\\0" in p:\n        return []', '    if not p or "\\0" in p or not os.path.lexists(p):\n        return []')],
    # F4 attached options and file:// URLs
    "m20_attached_short_option_skipped": [(D, '            if w.startswith("--") or not v.startswith(("/", "~", "./", "../")):\n                return None\n            w = v',
                                           "            return []")],
    "m21_ambiguous_option_skipped": [(D, '            if w.startswith("--") or not v.startswith(("/", "~", "./", "../")):\n                return None',
                                      '            if w.startswith("--") or not v.startswith(("/", "~", "./", "../")):\n                return []')],
    "m22_option_equals_value_skipped": [(D, '            w = w.split("=", 1)[1]\n        elif', '            return []\n        elif')],
    "m23_file_url_skipped": [(D, '        if m.group(0).lower() != "file://":', "        if True:")],
    "m24_file_url_host_accepted": [(D, '        if not rest.startswith("/") or "%" in rest:\n            return None', "        if False:\n            return None")],
    "m25_embedded_scheme_skipped": [(D, '    if "://" in w:\n        return None', '    if "://" in w:\n        return []')],
    "m26_separator_parts_dropped": [(D, '    for part in re.split(r"[=,:]", w):', "    for part in []:")],
    "m27_script_refs_old_option_rule": [(D, '            if "/" in t and not dyn and not any(c in t for c in "*?["):',
                                         '            if "/" in t and not t.startswith("-") and "://" not in t and not dyn and not any(c in t for c in "*?["):')],
    "m28_option_inside_option_value_accepted": [(D, '        if w.startswith("-") and ("/" in w or "~" in w):\n            return None', "        if False:\n            return None")],
    # F5 program keys
    "m29_imap_tunnel_dropped": [(D, '    "imap": {"tunnel": _P},', '    "imap": {},')],
    "m30_instaweb_keys_dropped": [(D, '    "instaweb": {"httpd": _P, "browser": _P, "modulepath": _P},', '    "instaweb": {},')],
    "m31_help_browser_dropped": [(D, '    "help": {"browser": _P},', '    "help": {},')],
    # F6 git's maybe-bool
    "m32_bool_strips_whitespace": [(D, "    lv = v.lower()  ", "    lv = v.strip().lower()  ")],
    "m33_empty_value_not_false": [(D, '    if v == "":\n        return False\n', "")],
}
# Expected survivors, each with the reason it cannot change observable behaviour (GITDIR-DECISIONS.md "Mutation results").
EQUIVALENT = {
    "a02_global_allowlist_ignored": "S1c3: the validator only admits values the global resolver already reads as naming no file "
                                    "(resolve_command(v) == [] is a validator rule), so skipping them in system/global scope changes no "
                                    "decision; kept so the allowlist is applied in every scope by construction, not by coincidence.",
    "a21_whitespace_edges_accepted": "S1c3: belt and braces: a value with a whitespace edge or run splits into an empty word, which the "
                                     "per-word pattern already refuses; kept as the explicit, readable rule.",
}
MODS = ["tests.test_gitdir", "tests.test_gitdir_s1c2", "tests.test_gitdir_s1c3", "tests.test_gitdir_r1fix", "tests.test_b0i_review", "tests.test_b0b_review", "tests.test_autonomy_gate", "tests.test_b0c_review"]
TIMEOUT = 900


def _copy(src, dst):
    files = subprocess.run(["git", "-C", src, "ls-files", "-co", "--exclude-standard", "-z"], capture_output=True, check=True).stdout
    for rel in filter(None, files.decode().split("\0")):
        s = os.path.join(src, rel)
        if os.path.isfile(s) and not os.path.islink(s):
            os.makedirs(os.path.dirname(os.path.join(dst, rel)), exist_ok=True)
            shutil.copy2(s, os.path.join(dst, rel))


def one(mid, src, base):
    dst = os.path.join(base, mid)
    _copy(src, dst)
    try:
        for f, old, new in M[mid]:
            path = os.path.join(dst, f)
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            if text.count(old) != 1:
                return "%s BADPATCH count=%d (%s)" % (mid, text.count(old), f)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text.replace(old, new))
        try:
            r = subprocess.run([sys.executable, "-m", "unittest"] + MODS, cwd=dst, capture_output=True, text=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            return "%s KILLED (timeout %ds)\n" % (mid, TIMEOUT)
        tail = r.stderr.strip().splitlines()
        fails = sorted({ln.split(" (")[0].split(": ", 1)[1] + " " + ln.split("(")[1].split(")")[0].rsplit(".", 2)[-2]
                        for ln in tail if ln.startswith(("FAIL:", "ERROR:"))})
        nondoc = [x for x in fails if "Docs" not in x]
        verdict = "KILLED" if nondoc else ("SURVIVED" if r.returncode == 0 else "DOC-ONLY")
        return "%s %s %s\n%s" % (mid, verdict, tail[-1] if tail else "", "\n".join("    " + x for x in fails[:6]))
    finally:
        shutil.rmtree(dst, ignore_errors=True)


def main(argv):
    src = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    jobs, ids, i = 6, [], 0
    while i < len(argv):
        if argv[i] in ("--src", "--jobs"):
            src, jobs = (os.path.realpath(argv[i + 1]), jobs) if argv[i] == "--src" else (src, int(argv[i + 1]))
            i += 2
            continue
        ids.append(argv[i])
        i += 1
    unknown = [x for x in ids if x not in M]
    if unknown:
        print("unknown mutant(s): %s" % " ".join(unknown))
        return 2
    base = tempfile.mkdtemp(prefix="gitdir-mut-")
    try:
        with ThreadPoolExecutor(jobs) as ex:
            res = list(ex.map(lambda m: one(m, src, base), ids or list(M)))
    finally:
        shutil.rmtree(base, ignore_errors=True)
    for line in res:
        print(line, flush=True)
    surv = [x.split()[0] for x in res if " KILLED " not in x and not x.split()[1:2] == ["KILLED"]]
    eq = [x for x in surv if x in EQUIVALENT and " SURVIVED " in next(r for r in res if r.split()[0] == x)]
    bad = [x for x in surv if x not in eq]
    print("\n%d mutant(s), %d KILLED, documented equivalent: %s, not killed: %s"
          % (len(res), len(res) - len(surv), " ".join(eq) or "none", " ".join(bad) or "none"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
