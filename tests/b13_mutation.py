#!/usr/bin/env python3
"""Mutation run for B13 stages S1/S1b (the bounded shell's pure parts, docs/autonomy/B13-S1-DECISIONS.md "Mutation results"), S2a (the
tier-L runner core/bsh.py, docs/autonomy/B13-S2A-DECISIONS.md "Mutation results": m07-m21, m41, m44, m60a/b and the r-mutants) and S2b (the
seccomp filter core/bsh_seccomp.py + its install, docs/autonomy/B13-S2B-DECISIONS.md "Results": m29-m35, m42a/b, m43, m45, m46, m48-m51 and
the b-mutants); runner mutants run against MODS_RUNNER, with the symlink race at BSH_RACE_N=200 instead of 2,000.

m01-m06, m25 and m27 are the S1 rows of the design's section 6.2 (the others, M7-M24, M26 and M28, are about the runner, which does not exist
in S1). The x-mutants are extra, written for the validator, the classifier and the descriptor. Same mechanics as scripts/h1_mutation.py: each
mutant is a list of textual changes (each old text must occur exactly once, else BADPATCH) applied together to a fresh copy of the kit at --src
(default: this checkout; tracked + untracked files, no .git) under a temp dir; the modules in MODS run on the copy. KILLED when a non-doc test
fails, SURVIVED when everything passes. Synthetic only: no network, nothing outside the temp dir is written.

Usage: tests/b13_mutation.py [--src DIR] [--jobs N] [ID ...]      (no ID: every mutant)"""
import os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

P, R = "core/autonomy_policy.py", "core/data/capabilities.json"
B = "core/bsh.py"
SC = "core/bsh_seccomp.py"
G = "scripts/gen_seccomp_table.py"
M = {
    # ---- design section 6.2, the S1 rows
    "m01_classify_ignores_profile": [(P, '        if r["profile"] != profile or "argv" not in r:', '        if "argv" not in r:')],
    "m02_no_match_is_empty_set": [(P, '        m = bsh_match(av, prof, reg) if "target" not in args else None\n        if m is None:\n            return frozenset({NO_CAPABILITY}), None',
                                   '        m = bsh_match(av, prof, reg) if "target" not in args else None\n        if m is None:\n            return frozenset(), None')],
    "m03_flag_after_operand_accepted": [(P, "        if operands and not (dd_after_operands and w == \"--\"):", "        if False:")],
    "m04_long_flag_prefix_abbreviation": [(P, '            fname, eq, val = w.partition("=")\n            if fname in forbidden or fname not in flags:',
                                           '            fname, eq, val = w.partition("=")\n            fname = next((k for k in sorted(flags) if k.startswith(fname)), fname)\n            if fname in forbidden or fname not in flags:')],
    "m05_match_argv_nul_check_dropped": [(P, 'all(isinstance(w, str) and "\\0" not in w for w in words)', 'all(isinstance(w, str) for w in words)')],
    "m06_operand_rule_dotdot_removed": [(R, '"pattern": "^(/|~)|(^|/)\\\\.\\\\.(/|$)"', '"pattern": "^(/|~)"')],
    "m25_ctx_bsh_in_canonical_ctx": [(P, '''            "agent": {"uid": uid, "gids": gids}}

''', '''            "agent": {"uid": uid, "gids": gids}, **({"bsh": ctx["bsh"]} if "bsh" in ctx else {})}

''')],
    "m27_git_write_rule_misses_root": [(R, '"pattern": "(?i)(^|[/\\\\\\\\])\\\\.git([/\\\\\\\\]|$)"', '"pattern": "(?i)([/\\\\\\\\])\\\\.git([/\\\\\\\\]|$)"')],
    # ---- extra: validator
    "x01_rule_capability_check_dropped": [(P, 'r["capabilities"] == want and want[0] in caps and caps[want[0]]["deny_class"] is None', "True")],
    "x02_executable_set_not_checked": [(P, "and av[0] in BSH_EXECUTABLES[prof])", "and True)")],
    "x03_git_verb_not_checked": [(P, 'if len(av) < 2 or av[1] not in BSH_GIT_VERBS:', "if len(av) < 2:")],
    "x04_prefix_overlap_not_checked": [(P, "if i != j and pa == pb and b[:len(a)] == a:", "if False:")],
    "x05_git_branch_shape_not_checked": [(P, 'if av[1] == "branch" and not (av == ["git", "branch", "--show-current"] and r["flags"] == {} and r["operands"] == "none"):',
                                          "if False:")],
    "x06_git_write_probe_check_off": [(P, '    for probe in _BSH_GIT_PROBES:\n        try:', '    for probe in ():\n        try:')],
    "x07_build_test_rule_shape_not_checked": [(P, 'if set(r) != {"id", "profile", "capabilities"}:', "if False:")],
    "x08_free_form_flag_kind_accepted": [(P, '(v is None or (isinstance(v, str) and v in BSH_FLAG_KINDS))', "True")],
    "x09_argv_rules_on_any_class": [(P, '    if name != "bounded_shell":\n        return ["tools: only the bounded_shell class may carry argv_rules/operand_rules"]\n', "")],
    # ---- extra: classifier and matcher
    "x10_path_may_start_with_dash": [(P, '_BSH_PATH = re.compile(r"[A-Za-z0-9_./][', '_BSH_PATH = re.compile(r"[-A-Za-z0-9_./][')],
    "x11_path_may_hold_dollar": [(P, 'r"[A-Za-z0-9_./][A-Za-z0-9_./+=:,@%-]{0,4095}\\Z")', 'r"[A-Za-z0-9_./][A-Za-z0-9_./+=:,@%$-]{0,4095}\\Z")')],
    "x12_rev_may_start_with_dash": [(P, '_BSH_REV = re.compile(r"[A-Za-z0-9_.][', '_BSH_REV = re.compile(r"[-A-Za-z0-9_.][')],
    "x13_git_format_allows_signature_placeholder": [(P, '"git_format": re.compile(r"(?!.*%G)[', '"git_format": re.compile(r"[')],
    "x14_dd_after_operands_off": [(P, "m = match_argv(argv[n:], r, _bsh_operands_ok, True)", "m = match_argv(argv[n:], r, _bsh_operands_ok, False)")],
    "x15_revs_then_paths_without_dd_means_paths": [(P, "cut = len(ops) if split is None else split          # without", "cut = 0 if split is None else split          # without")],
    "x16_cwd_not_checked_by_operand_rules": [(P, '    strings = [args.get("cwd", ".")]\n', "    strings = []\n")],
    "x17_argv_nul_not_a_shape_error": [(P, '(isinstance(av, list) and 1 <= len(av) <= SHELL_WORDS_MAX and all(isinstance(w, str) and "\\0" not in w for w in av)',
                                        '(isinstance(av, list) and 1 <= len(av) <= SHELL_WORDS_MAX and all(isinstance(w, str) for w in av)')],
    "x18_word_count_unbounded": [(P, "1 <= len(av) <= SHELL_WORDS_MAX and", "1 <= len(av) and")],
    "x19_build_test_accepts_argv": [(P, 'if r is None or "argv" in args or not _BSH_TARGET.match(args["target"]):', 'if r is None or not _BSH_TARGET.match(args["target"]):')],
    "x20_target_beside_argv_accepted": [(P, 'm = bsh_match(av, prof, reg) if "target" not in args else None', "m = bsh_match(av, prof, reg)")],
    "x21_fixed_argv_compared_by_executable_only": [(P, '        if argv[:n] != r["argv"]:', '        if argv[:1] != r["argv"][:1]:')],
    "x22_role_ceiling_ignores_argv_rules": [(P, '''            out |= ({c for r in t["argv_rules"] for c in r["capabilities"]} | {c for o in t["operand_rules"] for c in o["capabilities"]}
                    if "argv_rules" in t else set())''', "            pass")],
    "x23_dd_split_not_recorded": [(P, "            ended, split = True, len(operands)", "            ended, split = True, None")],
    # ---- extra: analyze / descriptor / ctx
    "x24_build_test_enabled": [(P, "BSH_BUILD_TEST_ENABLED = False", "BSH_BUILD_TEST_ENABLED = True")],
    "x25_cwd_symlink_escape_unchecked": [(P, '        if not _within(desc["cwd"], roots["workdir"][0]):', "        if False:")],
    "x26_ctx_bsh_unvalidated": [(P, 'if "bsh" in ctx and not _bsh_ctx_ok(ctx["bsh"]):', "if False:")],
    "x27_top_level_cwd_accepted": [(P, '        if call.get("cwd") is not None:\n            raise ValueError("bounded_shell takes its cwd in args, not beside them")\n', "")],
    "x28_backend_not_in_descriptor": [(P, 'desc["bsh"] = {"rule": _bsh_resolve(args, reg)[1], "backend": ctx.get("bsh")}', 'desc["bsh"] = {"rule": _bsh_resolve(args, reg)[1], "backend": None}')],
    "x29_rule_id_not_in_descriptor": [(P, 'desc["bsh"] = {"rule": _bsh_resolve(args, reg)[1],', 'desc["bsh"] = {"rule": None,')],
    "x30_cwd_not_resolved_in_descriptor": [(P, 'desc["cwd"] = os.path.realpath(os.path.join(roots["workdir"][0], args.get("cwd", ".")))',
                                            'desc["cwd"] = os.path.join(roots["workdir"][0], args.get("cwd", "."))')],
    "x31_match_profile_drops_operands_none_rule": [(P, '        if p["operands"] == "none" and operands:\n            return None\n        if p["operands"] == "paths":',
                                                    '        if p["operands"] == "paths":')],
    # ---- S1b: bounded-shell write operands through the git control resolver (B13-S1-DECISIONS.md "S1b")
    "s01_write_caps_not_wired": [(P, "            extra = frozenset(extra) | _bsh_write_caps(args, reg, roots, local[0])     # S1b", "            pass     # S1b")],
    "s02_write_profiles_empty": [(P, 'BSH_WRITE_PROFILES = ("write_worktree",)', "BSH_WRITE_PROFILES = ()")],
    "s03_control_reason_dropped": [(P, "        if (_protected(forms, roots, c) or gitdir.control_reason(forms, budget.check, allowed, allowlist=gal, created=created)", "        if (_protected(forms, roots, c) or False")],
    "s04_dir_mutation_reason_dropped": [(P, "                or gitdir.dir_mutation_reason(list(dict.fromkeys((lex, lex2))), budget.check, allowed, allowlist=gal, created=created)):", "                or False):")],
    "s05_first_operand_only": [(P, '    for p in list(m["operands"]) + list(m["paths"]):', '    for p in list(m["operands"])[:1] + list(m["paths"]):')],
    "s06_last_operand_only": [(P, '    for p in list(m["operands"]) + list(m["paths"]):', '    for p in list(m["operands"])[-1:] + list(m["paths"]):')],
    "s07_cwd_not_checked": [(P, "    if _protected((cwd_lex, cwd_real), roots, c) or gitdir.control_reason((cwd_lex, cwd_real), budget.check, allowed, allowlist=gal):", "    if False:")],
    "s08_cwd_ignored_for_operands": [(P, '    cwd_lex = os.path.normpath(os.path.join(wd, args.get("cwd", ".")))', "    cwd_lex = wd")],
    "s09_lexical_form_only": [(P, "        forms = tuple(dict.fromkeys((lex, lex2, real)))", "        forms = (lex,)")],
    "s10_real_form_dropped": [(P, "        forms = tuple(dict.fromkeys((lex, lex2, real)))", "        forms = tuple(dict.fromkeys((lex, lex2)))")],
    "s11_outside_check_dropped": [(P, "        if not all(any(_within(x, r) for r in allowed) for x in forms):\n            caps.add(c[\"outside_capability\"][\"write\"])\n        if (_protected",
                                   "        if False:\n            caps.add(c[\"outside_capability\"][\"write\"])\n        if (_protected")],
    "s12_credential_check_dropped": [(P, "        if _cred_path(forms, cr, allowed):\n            caps.add(c[\"credentials_capability\"])\n    if m[", "        if False:\n            caps.add(c[\"credentials_capability\"])\n    if m[")],
    "s13_registry_protected_dropped": [(P, "        if (_protected(forms, roots, c) or gitdir.control_reason(forms, budget.check, allowed, allowlist=gal, created=created)", "        if (gitdir.control_reason(forms, budget.check, allowed, allowlist=gal, created=created)")],
    "s14_moved_tree_check_removed": [(P, "        if _bsh_moved_tree_protected(os.path.join(cwd_lex, src)", "        if False and _bsh_moved_tree_protected(os.path.join(cwd_lex, src)")],
    "s15_moved_tree_not_rerooted": [(P, "        if _protected([here] + [os.path.join(d, rel) if rel else d for d in dsts], roots, c):", "        if _protected([here], roots, c):")],
    "s16_moved_tree_source_unchecked": [(P, "        if _protected([here] + [os.path.join(d, rel) if rel else d for d in dsts], roots, c):", "        if _protected([os.path.join(d, rel) if rel else d for d in dsts], roots, c):")],
    "s17_moved_tree_walk_unbounded": [(P, '            if n > limit:\n                raise ValueError("bounded_shell: the moved tree', '            if False:\n                raise ValueError("bounded_shell: the moved tree')],
    "s18_moved_tree_not_descended": [(P, "            stack.append(os.path.join(rel, name) if rel else name)", "            pass")],
    "s19_dir_mutation_lexical_only_no_lex2": [(P, "        lex2 = os.path.normpath(os.path.join(cwd_real, p))", "        lex2 = lex")],
    "s20_resolver_error_swallowed": [(P, "            extra = frozenset(extra) | _bsh_write_caps(args, reg, roots, local[0])     # S1b: one resolver for every writer",
                                      "            try:\n                extra = frozenset(extra) | _bsh_write_caps(args, reg, roots, local[0])\n            except ValueError:\n                pass")],
    "s21_mkdir_operands_skipped": [(P, "    m = bsh_match(args[\"argv\"], args[\"profile\"], reg)\n    if m is None:\n        return frozenset()\n    c = reg",
                                    "    m = bsh_match(args[\"argv\"], args[\"profile\"], reg)\n    if m is None or m[\"rule\"][\"id\"] == \"mkdir\":\n        return frozenset()\n    c = reg")],
    # ---- S2a: the tier-L runner core/bsh.py (B13-S2A-DECISIONS.md "Mutation results"); design section 6.2 rows M7-M21, M41, M44, M60
    "m07_fingerprint_comparison_skipped": [(B, '    if redo.get("fingerprint") is not None and redo["fingerprint"] != dec["fingerprint"]:\n        raise Refused("fingerprint_mismatch")',
                                            '    if False:\n        raise Refused("fingerprint_mismatch")')],
    "m08_execvp_path_lookup": [(B, "        os.execve(3, argv, env)                  # fexecve", "        os.execvp(argv[0], argv)                  # fexecve")],
    "m09_environ_merged": [(B, "        os.execve(3, argv, env)                  # fexecve", "        os.execve(3, argv, dict(os.environ, **env))                  # fexecve")],
    "m10_git_hookspath_prefix_removed": [(B, '"-c", "core.hooksPath=/dev/null", ', "")],
    "m11_git_allowlist_becomes_denylist": [(B, "        if not allowed or key not in allowed:",
                                            '        if (section, key) in (("core", "fsmonitor"), ("core", "pager"), ("core", "editor"), ("core", "sshcommand")) or section in ("filter", "diff", "alias"):')],
    "m12_include_path_allowed": [(B, '        if section in ("include", "includeif"):\n            return "git_config_include"', '        if False:\n            return "git_config_include"'),
                                 (B, '    ("gc", None): frozenset(("auto",)),\n', '    ("gc", None): frozenset(("auto",)),\n    ("include", None): frozenset(("path",)), ("includeif", "*"): frozenset(("path",)),\n')],
    "m13_commondir_back_pointer_lexical": [(B, "            if os.path.realpath(back) != os.path.realpath(dot):", "            if os.path.normpath(back) != os.path.normpath(dot):")],
    "m14_refer_not_handled": [(B, '"handled_access_fs": (1 << (16 if abi >= 5 else 15)) - 1,', '"handled_access_fs": ((1 << (16 if abi >= 5 else 15)) - 1) & ~REFER,')],
    "m15_net_not_handled": [(B, '"handled_access_net": NET_BIND_TCP | NET_CONNECT_TCP}', '"handled_access_net": 0}')],
    "m16_no_new_privs_not_set": [(B, '            if _libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:\n                raise OSError(ctypes.get_errno(), "no_new_privs")',
                                  '            if False:\n                raise OSError(ctypes.get_errno(), "no_new_privs")')],
    "m17_restrict_failure_ignored": [(B, '            _sys("landlock_restrict_self", ctypes.c_int(rfd), ctypes.c_uint32(0))',
                                      '            _libc.syscall(ctypes.c_long(_SYS["landlock_restrict_self"]), ctypes.c_int(rfd), ctypes.c_uint32(0))')],
    "m18_subreaper_not_set": [(B, "    if _libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:", "    if False:")],
    "m19_only_direct_child_killed": [(B, "    orphans = _kill_tree(child)", "    orphans = set()\n    os.waitpid(child, 0)")],
    "m20_cap_before_redaction": [(B, '    red = safety.redact_text(raw.decode("utf-8", "replace"))', '    red = safety.redact_text(raw.decode("utf-8", "replace")[:lim["out_bytes"]])')],
    "m21_close_fds_false": [(B, "        try:\n            _sys(\"close_range\", ctypes.c_uint(5), ctypes.c_uint(0xFFFFFFFF), ctypes.c_uint(0))   # only 0/1/2 (+3, 4: close-on-exec)\n"
                                "        except OSError:\n            os.closerange(5, resource.getrlimit(resource.RLIMIT_NOFILE)[0])", "        pass")],
    "m41_pre_exec_rerun_skipped": [(B, "    redo = gate.decide(call, frozenset(grants), reg, {}, ctx)       # the SAME gate", "    redo = dict(dec)       # the SAME gate")],
    "m44_rlimit_hard_not_lowered": [(B, "        resource.setrlimit(res, (v, v))", "        resource.setrlimit(res, (v, h))")],
    "m60a_scratch_root_granted": [(B, "        gr = profile_grants(args[\"profile\"], workdir, gitdirs)\n", "        gr = profile_grants(args[\"profile\"], workdir, gitdirs) + [(scratch, W_TREE)]\n")],
    "m60b_scratch_root_not_0700": [(B, '    scratch = tempfile.mkdtemp(prefix="run-", dir=state)\n', '    scratch = tempfile.mkdtemp(prefix="run-", dir=state)\n    os.chmod(scratch, 0o755)\n'),
                                   (B, "        if mode_before != 0o700:", "        if False:")],
    # ---- S2a extra: the runner's own checks
    "r01_exe_owner_not_checked": [(B, "        if s.st_uid not in TRUSTED_EXE_OWNERS or s.st_mode & 0o022:", "        if s.st_mode & 0o022:")],
    "r02_exe_basename_not_checked": [(B, "            if os.path.basename(os.path.realpath(cand)) != name:", "            if False:")],
    "r03_exe_rule_names_not_checked": [(B, "    if not (isinstance(name, str) and _EXE_NAME.match(name) and name in names):", "    if not (isinstance(name, str) and _EXE_NAME.match(name)):")],
    "r04_core_dumps_allowed": [(B, "(resource.RLIMIT_CORE, 0)):", "(resource.RLIMIT_CORE, 1 << 20)):")],
    "r05_nproc_not_set": [(B, "(resource.RLIMIT_NPROC, nproc), ", "")],
    "r06_no_new_session": [(B, "        os.setsid()\n", "        pass\n")],
    "r07_stdin_inherited": [(B, "        os.dup2(null, 0)\n", "        pass\n")],
    "r08_wall_clock_off": [(B, "        if term_at is None and now >= deadline:", "        if False:")],
    "r09_no_sigkill_escalation": [(B, "            _killpg(child, signal.SIGKILL)\n        pump(0.02)", "            pass\n        pump(0.02)")],
    "r10_setup_failure_reported_as_ran": [(B, "    if bufs[ep_r]:", "    if False:")],
    "r11_grant_refusal_off": [(B, "            if _within(r, p) or (not inside_ok and _within(p, r)):", "            if False:")],
    "r12_cwd_containment_off": [(B, '    if not _within(cwd, workdir):\n        raise Refused("cwd_outside_workdir")', '    if False:\n        raise Refused("cwd_outside_workdir")')],
    "r13_build_test_not_refused_first": [(B, '    if args.get("profile") == "build_test":\n        raise Refused("confinement_insufficient")', '    if False:\n        raise Refused("confinement_insufficient")')],
    "r14_arch_not_checked": [(B, '    if not arch_ok():\n        raise Refused("arch_unsupported")\n    abi = landlock_abi()\n    if abi < 4:\n        raise Refused("confinement_unavailable")\n    if not (isinstance(dec',
                              '    if False:\n        raise Refused("arch_unsupported")\n    abi = landlock_abi()\n    if abi < 4:\n        raise Refused("confinement_unavailable")\n    if not (isinstance(dec')],
    "r15_decision_reason_not_checked": [(B, 'dec.get("outcome") == "allow" and dec.get("reason_code") == "within_policy"', 'dec.get("outcome") == "allow"')],
    "r16_permission_edit_not_typed": [(B, '        if reg["confinement"]["protected_capability"] in (redo.get("capabilities") or ()):\n            raise Refused("permission_edit")',
                                       '        if False:\n            raise Refused("permission_edit")')],
    "r17_precheck_accepts_park": [(B, '    if (redo.get("outcome"), redo.get("reason_code")) != ("allow", "within_policy"):', '    if redo.get("outcome") not in ("allow", "park"):')],
    "r18_write_lock_not_taken": [(B, '    lock = worktree_lock(workdir, req.get("lock_timeout_s", lim["lock_timeout_s"])) if args["profile"] == "write_worktree" else _nolock()', "    lock = _nolock()")],
    "r19_git_config_not_checked": [(B, "        why = git_config_refusal(info)\n", "        why = None\n")],
    "r20_config_worktree_ignored": [(B, '        if os.path.lexists(os.path.join(g, "config.worktree")):', "        if False:")],
    "r21_separate_gitdir_outside_accepted": [(B, '            common = gd\n            if not _within(gd, workdir):\n                raise Refused("repo_mismatch")', "            common = gd")],
    "r22_repo_top_outside_accepted": [(B, '    if not _within(top, workdir):\n        raise Refused("repo_outside_workdir")', '    if False:\n        raise Refused("repo_outside_workdir")')],
    "r23_home_inherited": [(B, 'HOME=os.path.join(scratch, "home")', 'HOME=os.environ.get("HOME", "/")')],
    "r24_tmp_in_toolchain": [(B, 'TOOLCHAIN = ("/usr", "/lib", "/lib64", "/bin", "/etc/ld.so.cache")', 'TOOLCHAIN = ("/usr", "/lib", "/lib64", "/bin", "/etc/ld.so.cache", "/tmp")')],
    "r25_read_only_gets_write_grant": [(B, '    out[worktree] = R_DIR if profile == "read_only" else W_TREE', "    out[worktree] = W_TREE")],
    "r26_exe_opened_unchecked": [(B, "        return pol.open_checked(target, os.O_RDONLY)", '        return os.open(target["path"], os.O_RDONLY | os.O_CLOEXEC)')],
    "r27_enabled_without_seccomp": [(B, "    return ENABLED is True and SECCOMP_INSTALL is not None", "    return ENABLED is True")],
    "r28_run_unguarded": [(B, '    if not _enabled():\n        return _result(reason="disabled")', '    if False:\n        return _result(reason="disabled")')],
    "r29_enabled_true": [(B, "ENABLED = False ", "ENABLED = True ")],
    "r30_write_tree_grants_file_writes": [(B, "W_TREE = R_DIR | MAKE_DIR | MAKE_REG | REMOVE_DIR | REMOVE_FILE | REFER ", "W_TREE = R_DIR | MAKE_DIR | MAKE_REG | REMOVE_DIR | REMOVE_FILE | REFER | WRITE_FILE | TRUNCATE ")],
    "r31_symlink_creation_granted": [(B, "W_TREE = R_DIR | MAKE_DIR | MAKE_REG | REMOVE_DIR | REMOVE_FILE | REFER ", "W_TREE = R_DIR | MAKE_DIR | MAKE_REG | REMOVE_DIR | REMOVE_FILE | REFER | MAKE_SYM ")],
    "r32_multicall_identity_not_rechecked": [(B, "            if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != tuple(exe_ident):", "            if False:")],
    "r33_multicall_run_by_fexecve": [(B, "                if os.fstat(efd).st_nlink == 1:", "                if True:")],
    # ---- S2b: the seccomp filter (B13-S2B-DECISIONS.md "Results"); design section 6.2 rows M29-M35, M42, M43, M45, M46, M48-M51
    "m29_socket_unix_allowed": [(SC, '    ("N1", DENY, ("socket",)),', '    ("N1", "arg:socket_inet_only", ("socket",)),'),
                                (SC, '    if kind == "ioctl":', '    if kind == "socket_inet_only":\n        return [(BPF_LD_W_ABS, 0, 0, off_arg_lo(0)), (BPF_JEQ_K, 0, 1, AF_UNIX), R(ALLOW), R(DENY)]\n    if kind == "ioctl":')],
    "m30_io_uring_setup_allowed": [(SC, '    ("N4", DENY, ("io_uring_setup", "io_uring_enter", "io_uring_register")),', '    ("N4", DENY, ("io_uring_enter", "io_uring_register")), ("N4x", ALLOW, ("io_uring_setup",)),')],
    "m31_io_uring_enter_allowed": [(SC, '    ("N4", DENY, ("io_uring_setup", "io_uring_enter", "io_uring_register")),', '    ("N4", DENY, ("io_uring_setup", "io_uring_register")), ("N4x", ALLOW, ("io_uring_enter",)),')],
    "m32_arch_check_missing": [(SC, "            (BPF_JEQ_K, 1, 0, AUDIT_ARCH_X86_64),", "            (BPF_JGE_K, 1, 0, 0),")],
    "m33_x32_check_missing": [(SC, "            (BPF_JSET_K, 0, 1, X32_BIT),", "            (BPF_JSET_K, 0, 1, 0),")],
    "m34_path_chmod_allowed": [(SC, '    ("M1", DENY, ("chmod", "fchmodat", "fchmodat2", "chown",', '    ("M1x", ALLOW, ("chmod", "fchmodat")), ("M1", DENY, ("fchmodat2", "chown",')],
    "m35_fchownat_allowed": [(SC, '"lchown", "fchownat", "setxattr"', '"lchown", "setxattr"'), (SC, '    ("M2", ALLOW, ("fchmod", ', '    ("M2", ALLOW, ("fchownat", "fchmod", ')],
    "m42a_prlimit_high_word": [(SC, '    if kind == "pid_zero":          # S4: pid != 0 -> EPERM\n        return [(BPF_LD_W_ABS, 0, 0, off_arg_lo(0)),',
                                '    if kind == "pid_zero":          # S4: pid != 0 -> EPERM\n        return [(BPF_LD_W_ABS, 0, 0, off_arg_lo(0) + 4),')],
    "m42b_prlimit_missing": [(SC, '    ("S4", "arg:pid_zero", ("prlimit64",)),', '    ("S4", ALLOW, ("prlimit64",)),')],
    "m43_kill_pid_unsigned": [(SC, '    if kind == "pid_signed":        # S1: pid < 0 (signed low word) -> EPERM\n        return [(BPF_LD_W_ABS, 0, 0, off_arg_lo(0)),\n                (BPF_JGE_K, 1, 0, SIGN_BIT),',
                               '    if kind == "pid_signed":        # S1: pid < 0 (signed low word) -> EPERM\n        return [(BPF_LD_W_ABS, 0, 0, off_arg_lo(0)),\n                (BPF_JGT_K, 1, 0, 0xFFFFFFFF),')],
    "m45_seccomp_load_failure_ignored": [(B, '    if _libc.syscall(ctypes.c_long(_SYS["seccomp"]), ctypes.c_uint(SECCOMP_SET_MODE_FILTER), ctypes.c_uint(0), ctypes.byref(fp)) != 0:\n        raise _Stage("seccomp", ctypes.get_errno() or errno.EINVAL)',
                                          '    _libc.syscall(ctypes.c_long(_SYS["seccomp"]), ctypes.c_uint(SECCOMP_SET_MODE_FILTER), ctypes.c_uint(0), ctypes.byref(fp))')],
    "m46_sysv_ipc_allowed": [(SC, '    ("I1", DENY, ("shmget",', '    ("I1", ALLOW, ("shmget",')],
    "m48_above_max_allowed": [(SC, "    prog.append(_ret(NOSYS))                              # X2 above the table max", "    prog.append(_ret(ALLOW))                              # X2 above the table max")],
    "m49_clone3_eperm": [(SC, '    ("P2", NOSYS, ("clone3",)),', '    ("P2", DENY, ("clone3",)),')],
    "m50_socketpair_domain_only": [(SC, "                (BPF_JEQ_K, 2, 0, SOCK_STREAM),", "                (BPF_JGE_K, 2, 0, 0),")],
    "m51_socketpair_type_not_masked": [(SC, "                (BPF_ALU_AND_K, 0, 0, 0xFFFFFFFF & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)),", "                (BPF_ALU_AND_K, 0, 0, 0xFFFFFFFF),")],
    # ---- S2b extra: the BPF builder, the classification and the install
    "b01_jump_offset_off_by_one": [(SC, "        prog.append((BPF_JGT_K, len(block), 0, hi))", "        prog.append((BPF_JGT_K, len(block) - 1, 0, hi))")],
    "b02_jge_instead_of_jgt": [(SC, "        prog.append((BPF_JGT_K, len(block), 0, hi))", "        prog.append((BPF_JGE_K, len(block), 0, hi))")],
    "b03_runs_merge_across_actions": [(SC, "            while hi + 1 <= tab[\"max\"] and cls[hi + 1][1] == action:", "            while hi + 1 <= tab[\"max\"] and cls[hi + 1][1] in ACTION_RET:")],
    "b04_args_high_word_loaded": [(SC, "    return 16 + 8 * i", "    return 20 + 8 * i")],
    "b05_gaps_allowed": [(SC, '("X2", NOSYS, None)', '("X2", ALLOW, None)')],
    "b06_tioclinux_not_checked": [(SC, "                (BPF_JEQ_K, 3, 0, TIOCLINUX),", "                (BPF_JEQ_K, 3, 0, TIOCSTI),")],
    "b07_clone_mask_misses_newuser": [(SC, "0x08000000 | 0x10000000 | 0x20000000", "0x08000000 | 0x20000000")],
    "b08_tgid_zero_allowed": [(SC, "                (BPF_JEQ_K, 2, 0, 0),\n                (BPF_JGE_K, 1, 0, SIGN_BIT),", "                (BPF_JEQ_K, 2, 0, 0xFFFFFFFF),\n                (BPF_JGE_K, 1, 0, SIGN_BIT),")],
    "b09_which_not_checked": [(SC, "            (BPF_JEQ_K, 0, 3, which),", "            (BPF_JGE_K, 0, 3, 0),")],
    "b10_unclassified_name_allowed": [(SC, "    if missing:\n        raise PolicyError", "    if False:\n        raise PolicyError"),
                                      (SC, "        out[nr] = (owner[name][0], owner[name][1], name) if name is not None", "        out[nr] = (owner.get(name, (\"X1\", ALLOW))[0], owner.get(name, (\"X1\", ALLOW))[1], name) if name is not None")],
    "b11_duplicate_name_accepted": [(SC, "            if n in owner:\n                raise PolicyError", "            if False:\n                raise PolicyError")],
    "b12_fall_through_not_detected": [(SC, '            raise PolicyError("argument block falls through")', "            continue")],
    "b13_kill_only_pid_minus_one": [(SC, '    if kind == "pid_signed":        # S1: pid < 0 (signed low word) -> EPERM\n        return [(BPF_LD_W_ABS, 0, 0, off_arg_lo(0)),\n                (BPF_JGE_K, 1, 0, SIGN_BIT),',
                                     '    if kind == "pid_signed":        # S1: pid < 0 (signed low word) -> EPERM\n        return [(BPF_LD_W_ABS, 0, 0, off_arg_lo(0)),\n                (BPF_JEQ_K, 1, 0, 0xFFFFFFFF),')],
    "b14_seqpacket_refused": [(SC, "                (BPF_JEQ_K, 1, 0, SOCK_SEQPACKET),", "                (BPF_JEQ_K, 1, 0, 2),")],
    "b15_install_arch_not_checked": [(B, '    if not arch_ok():\n        raise _Stage("seccomp", errno.EINVAL)', '    if False:\n        raise _Stage("seccomp", errno.EINVAL)')],
    "b16_install_nnp_not_checked": [(B, "    if _libc.prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1:", "    if False:")],
    "b17_killed_by_policy_not_reported": [(B, "                  killed_by_policy=raw[\"signal\"] == signal.SIGSYS,", "                  killed_by_policy=False,")],
    "b18_hook_not_wired": [(B, "SECCOMP_INSTALL = install_seccomp ", "SECCOMP_INSTALL = None ")],
    # ---- S2b review fixes: group SIGIO owner (fcntl/ioctl) and the generator's strict definition lines
    "o01_setown_sign_unchecked": [(SC, "                (BPF_JEQ_K, 0, 2, F_SETOWN),\n                (BPF_LD_W_ABS, 0, 0, off_arg_lo(2)),\n                (BPF_JGE_K, 1, 0, SIGN_BIT),",
                                   "                (BPF_JEQ_K, 0, 2, F_SETOWN),\n                (BPF_LD_W_ABS, 0, 0, off_arg_lo(2)),\n                (BPF_JGT_K, 1, 0, 0xFFFFFFFF),")],
    "o02_setown_ex_allowed": [(SC, "                (BPF_JEQ_K, 4, 0, F_SETOWN_EX),", "                (BPF_JEQ_K, 4, 0, 0xFFFF),")],
    "o03_fiosetown_unchecked": [(SC, "                (BPF_JEQ_K, 2, 0, FIOSETOWN),", "                (BPF_JEQ_K, 2, 0, TIOCSTI),")],
    "o04_siocspgrp_unchecked": [(SC, "                (BPF_JEQ_K, 1, 0, SIOCSPGRP),", "                (BPF_JEQ_K, 1, 0, TIOCSTI),")],
    "o05_setown_owner_high_word": [(SC, "                (BPF_LD_W_ABS, 0, 0, off_arg_lo(2)),\n                (BPF_JGE_K, 1, 0, SIGN_BIT),", "                (BPF_LD_W_ABS, 0, 0, off_arg_lo(2) + 4),\n                (BPF_JGE_K, 1, 0, SIGN_BIT),")],
    "o06_fcntl_unfiltered": [(SC, '    ("F1", "arg:fcntl", ("fcntl",)),', '    ("F1", ALLOW, ("fcntl",)),')],
    "g01_bad_define_line_skipped": [(G, "            if _ANY_DEF.match(line.strip()):", "            if False:")],
    "b19_filter_installed_before_landlock": [(B, '        _landlock(grants, abi)\n        stage = "caps"', '        stage = "seccomp"\n        if SECCOMP_INSTALL is not None:\n            SECCOMP_INSTALL()\n        _landlock(grants, abi)\n        stage = "caps"')],
}
# Expected survivors, each with the reason it cannot change observable behaviour (B13-S1-DECISIONS.md "S1b results").
EQUIVALENT = {
    "s03_control_reason_dropped": "dir_mutation_reason runs gitdir._reason (the whole of control_reason) on a superset of the same forms: "
                                  "it is given lex and lex2 and adds realpath(dirname)+basename and, when the operand exists, its realpath "
                                  "(for a missing basename these equal realpath(lex)); the global state is computed the same way. The call is "
                                  "kept for clarity and so that a future narrowing of dir_mutation_reason cannot silently drop the inside check.",
    "r12_cwd_containment_off": "the runner's own gate re-run (autonomy_policy.analyze) already adds write_outside_workdir for a cwd whose "
                               "realpath leaves the workdir (x25), which is never within_policy (outside_grant without it, a stop-list hit "
                               "with it), so the precheck refuses first; the runner check is defense in depth for a future analyze change.",
}
MODS_RUNNER = ["tests.test_bsh_runner", "tests.test_no_runner", "tests.test_bsh_seccomp"]   # S2a/S2b mutants (B or SC): the runner's tests
MODS = ["tests.test_bsh", "tests.test_bsh_s1b", "tests.test_no_runner", "tests.test_autonomy_gate", "tests.test_autonomy_schemas", "tests.test_b0b_review", "tests.test_b0d_review", "tests.test_b0f_review"]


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
        runner = any(f in (B, SC, G) for f, _o, _n in M[mid])
        env = dict(os.environ, BSH_RACE_N=os.environ.get("BSH_RACE_N", "200"))         # the race test at N=200 per mutant (N=2000 in make test)
        r = subprocess.run([sys.executable, "-m", "unittest"] + (MODS_RUNNER if runner else MODS), cwd=dst, capture_output=True, text=True,
                           timeout=1800, env=env, stdin=subprocess.DEVNULL)
        tail = r.stderr.strip().splitlines()
        fails = sorted({ln.split(" (")[0].split(": ", 1)[1] + " " + ln.split("(")[1].split(")")[0].rsplit(".", 2)[-2]
                        for ln in tail if ln.startswith(("FAIL:", "ERROR:"))})
        nondoc = [x for x in fails if "Docs" not in x]
        refused = r.returncode != 0 and not nondoc and "invalid capability registry" in r.stderr   # the validator refused the mutated registry
        verdict = "KILLED" if nondoc or refused else ("SURVIVED" if r.returncode == 0 else "DOC-ONLY")
        return "%s %s %s\n%s" % (mid, verdict, tail[-1] if tail else "", "\n".join("    " + x for x in fails[:4]))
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
    base = tempfile.mkdtemp(prefix="b13-mut-")
    try:
        with ThreadPoolExecutor(jobs) as ex:
            res = list(ex.map(lambda m: one(m, src, base), ids or list(M)))
    finally:
        shutil.rmtree(base, ignore_errors=True)
    for line in res:
        print(line, flush=True)
    surv = [x.split()[0] for x in res if " KILLED " not in x]
    eq = [x for x in surv if x in EQUIVALENT and " SURVIVED " in next(r for r in res if r.split()[0] == x)]
    bad = [x for x in surv if x not in eq]
    print("\n%d mutant(s), %d KILLED, documented equivalent: %s, not killed: %s"
          % (len(res), len(res) - len(surv), " ".join(eq) or "none", " ".join(bad) or "none"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
