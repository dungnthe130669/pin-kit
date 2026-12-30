#!/usr/bin/env python3
"""Mutation run for the H1 evidence-store integration and its H1b/H1c fixes (docs/autonomy/H1-DECISIONS.md, H1B-DECISIONS.md and
H1C-DECISIONS.md "Mutation results"). The o01-o18 mutants are review pass 11's own set, re-expressed where the code text moved.

Each mutant is a list of textual changes (each old text must occur exactly once, else BADPATCH), applied together to a fresh copy of the
kit at --src (default: this checkout; tracked + untracked files, no .git) under a temp dir. The modules in MODS run on the copy. A
mutant is KILLED when a non-documentation test fails, SURVIVED when everything passes. Synthetic only: no network, nothing outside
the temp dir is written.

Usage: scripts/h1_mutation.py [--src DIR] [--jobs N] [ID ...]      (no ID: every mutant)"""
import os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

G, L, E, R = "core/autonomy_gate.py", "core/decision_log.py", "core/evidence_store.py", "core/data/capabilities.json"
_GATE_CHECK = ("            evidence.require_resolvable(list(evidence_ids))  # H1b #7: the caller's ids resolve BEFORE anything is stored; "
               "else park gate_error")
_LOG_CHECK = '        rec["evidence_binding"] = resolver.bind(cited_ids(rec, esc))'
_PUT = '                desc_id = evidence.put(cap)["evidence_id"]'
_SYMLINK = ('    if os.path.realpath(store.given) != store.given or store.root != store.given:\n'
            '        return ["evidence store path passes through a symlink (give its real path)"]\n')
M = {
    # H1 / AUT-30: resolution at write time (re-expressed on the H1b code: the gate check runs before the put, append binds)
    "h1a_gate_resolution_removed": [(G, _GATE_CHECK, "            pass")],
    "h1ag_gate_and_log_resolution_removed": [(G, _GATE_CHECK, "            pass"), (L, _LOG_CHECK, '        rec["evidence_binding"] = resolver.bind([])')],
    "h1f_append_resolution_removed": [(L, _LOG_CHECK, '        rec["evidence_binding"] = resolver.bind([])')],
    "h1g_append_resolver_optional": [(L, "    _check_resolver(resolver)\n", ""),
                                     (L, _LOG_CHECK, "        if resolver is not None:\n    " + _LOG_CHECK)],
    "h1h_verify_ignores_resolver": [(L, "    bad = _bad_ids(resolver, bound)", "    bad = _bad_ids(None, bound)")],
    # AUT-31: the descriptor
    "h1b_pseudo_id_fabricated_again": [(G, "([action_evidence_id] if cites_action else [])",
                                        '(["ev-" + d["fingerprint"][:16]] if cites_action else [])')],
    "h1q_escalation_record_invents_nothing_check_off": [(G, "    if cites_action and not (isinstance(action_evidence_id, str)",
                                                         "    if False and not (isinstance(action_evidence_id, str)")],
    "h1j_descriptor_stored_for_every_decision": [(G, '            if d["escalate"] and d["action"] is not None:  # AUT-31',
                                                  '            if d["action"] is not None:  # AUT-31')],
    # H4 / D5: the store is protected and not agent-writable
    "h1c_store_writability_unchecked": [(G, "        if (p == root or os.path.lexists(p)) and pol._agent_can_replace(p, ag[0], ag[1]):",
                                         "        if False:")],
    "h1d_store_root_not_in_gate_ctx": [(G, "checkpoint=anchor.dir, evidence=evidence.root))", "checkpoint=anchor.dir))")],
    "h1e_protected_entry_dropped": [(R, '      {"id": "evidence_store", "root": "evidence", "match": ""},\n', "")],
    # D7: self-grounding
    "h1i_self_grounding_ignored": [(E, "    if goal_id is not None and _self_grounded_claim(claim, store, goal_id):\n        return False\n", "")],
    "h1l_self_grounding_not_transitive": [(E, ' or any(self.is_self_grounded(i, goal_id, seen) for i in p["derived_from"])', "")],
    # review pass 10 mutants that SURVIVED on 0.25.11 (re-expressed on the H1b code; H1B-DECISIONS.md "Mutation results")
    "r05_symlink_check_dropped": [(G, _SYMLINK, "")],
    "r06_store_type_loosened": [(G, "    if type(store) is not evidence_store.Store:", "    if store is None:")],
    "r09_bad_ids_fail_open": [(L, '        return {i: "evidence store does not verify" for i in [None] + [e[0] for e in entries]}', "        return {}")],
    "r16_store_root_not_realpath": [(E, "        self.root = os.path.realpath(root)", "        self.root = os.path.abspath(root)")],
    # H1b #1: the epoch
    "b1a_epoch_never_starts": [(L, '    epoch = next((i for i, r in enumerate(recs) if isinstance(r, dict) and "evidence_binding" in r), None)',
                                "    epoch = None")],
    "b1b_monotone_rule_dropped": [(L, '        if epoch is not None and i > epoch and "evidence_binding" not in r:', "        if False:")],
    "b1c_append_writes_no_binding": [(L, _LOG_CHECK, "        resolver.require_resolvable(cited_ids(rec, esc))")],
    "b1d_append_accepts_a_caller_binding": [(L, '        body = {k: v for k, v in body.items() if k != "evidence_binding"} if isinstance(body, dict) else body\n', ""),
                                            (L, _LOG_CHECK, '        rec.setdefault("evidence_binding", resolver.bind(cited_ids(rec, esc)))')],
    # H1b #3: the verified index and the binding
    "b3a_head_check_dropped": [(E, '                    and (_sha(lines[n - 1]) if n else None) == b.get("index_head")):', "                    ):")],
    "b3b_content_hash_check_dropped": [(E, '            elif any(recs[i]["content_sha256"] != x for i, x in zip(ids, shas)):', "            elif False:")],
    "b3c_cited_ids_check_dropped": [(E, "            elif named != ids:", "            elif False:")],
    "b3d_read_path_ignores_chain": [(E, "            errs, r = self._line_errors(len(lines) + 1, ln, prev)\n            if errs:",
                                     "            errs, r = self._line_errors(len(lines) + 1, ln, prev)\n            if r is None:")],
    "b3e_cache_ignores_prefix_change": [(E, "        if not (len(data) >= n0 and h.hexdigest() == digest):", "        if not (len(data) >= n0):")],
    # H1b #4: size and incremental cost
    "b4a_descriptor_cap_removed": [(E, "    if len(data) > DESCRIPTOR_MAX:", "    if False:")],
    "b4b_descriptor_ascii": [(E, '        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")',
                              '        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")')],
    "b4c_stat_cache_ignores_ctime": [(E, "            ident = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)",
                                      "            ident = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)")],
    "b4d_put_skips_blob_check": [(E, '            if any(not self._read_blob(it["content_sha256"], it["size"], cached=True) for it in recs.values()):',
                                  "            if False:")],
    # H1b LOW
    "b5a_append_resolver_type_loosened": [(L, "    if type(resolver) is not evidence_store.Store:    # H1b #5", "    if resolver is None:    # H1b #5")],
    "b5b_append_and_verify_resolver_type_loosened": [(L, "    if type(resolver) is not evidence_store.Store:    # H1b #5", "    if resolver is None:    # H1b #5"),
                                                     (L, '    if type(resolver) is not evidence_store.Store:\n        return {i: "evidence resolver',
                                                      '    if False:\n        return {i: "evidence resolver')],
    "b7a_caller_ids_resolved_after_put": [(G, _GATE_CHECK + "\n", ""), (G, _PUT + "\n", _PUT + "\n" + _GATE_CHECK + "\n")],
    "b11a_blob_follows_symlinks": [(E, "            fd = os.open(sha, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)",
                                    "            fd = os.open(sha, os.O_RDONLY | os.O_NONBLOCK, dir_fd=dfd)")],
    # review pass 11 mutants (o13 re-expressed: the bound list now also carries pre-epoch records, H1c C4)
    "o01_epoch_is_last_bound_record": [(L, '    epoch = next((i for i, r in enumerate(recs) if isinstance(r, dict) and "evidence_binding" in r), None)',
                                        '    epoch = next((i for i, r in reversed(list(enumerate(recs))) if isinstance(r, dict) and "evidence_binding" in r), None)')],
    "o02_monotone_off_by_one": [(L, 'if epoch is not None and i > epoch and "evidence_binding" not in r:',
                                 'if epoch is not None and i > epoch + 1 and "evidence_binding" not in r:')],
    "o03_head_not_compared_at_full_length": [(E, '(_sha(lines[n - 1]) if n else None) == b.get("index_head"))',
                                              '((_sha(lines[n - 1]) if n else None) == b.get("index_head") or n == len(lines)))')],
    "o04_content_hash_prefix_only": [(E, 'elif any(recs[i]["content_sha256"] != x for i, x in zip(ids, shas)):',
                                      'elif any(recs[i]["content_sha256"][:16] != x[:16] for i, x in zip(ids, shas)):')],
    "o05_cache_hit_ignores_cached_flag": [(E, "if cached and self._hashed.get(sha) == ident:", "if self._hashed.get(sha) == ident:")],
    "o06_cache_hit_skips_hash_any_ident": [(E, "if cached and self._hashed.get(sha) == ident:", "if cached and sha in self._hashed:")],
    "o07_symlink_check_only_root_vs_given": [(G, "if os.path.realpath(store.given) != store.given or store.root != store.given:",
                                              "if store.root != store.given:")],
    "o08_symlink_check_only_realpath_given": [(G, "if os.path.realpath(store.given) != store.given or store.root != store.given:",
                                               "if os.path.realpath(store.given) != store.given:")],
    "o09_objects_dir_follows_symlink": [(E, "dfd = os.open(self.objects, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)",
                                         "dfd = os.open(self.objects, os.O_RDONLY | os.O_DIRECTORY)")],
    "o10_index_follows_symlink": [(E, "fd = os.open(self.index, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)",
                                   "fd = os.open(self.index, os.O_RDONLY | os.O_NONBLOCK)")],
    "o11_descriptor_cap_off_by_one": [(E, "if len(data) > DESCRIPTOR_MAX:", "if len(data) >= DESCRIPTOR_MAX:")],
    "o12_escalation_line_binding_errors_dropped": [(L, "if bad and gate_line.get(eid, -1) in bad:", "if False:")],
    "o13_verify_binds_without_escalation_ids": [(L, '    bound = [(i, cited_ids(r, esc_of.get(r.get("gate_decision_id")) if r.get("kind") == "gate" else None),\n',
                                                 "    bound = [(i, cited_ids(r),\n")],
    "o14_index_canonical_check_dropped": [(E, "if _canonical(r).encode() != ln:", "if False:")],
    "o15_index_one_kind_check_dropped": [(E, 'if it is not None and (it["kind"], it["content_sha256"], it["size"]) != (r["kind"], r["content_sha256"], r["size"]):',
                                          "if False:")],
    "o16_check_bindings_skips_blob": [(E, 'if any(not (isinstance(i, str) and ID_RX.match(i) and i in recs and self._blob_ok(recs[i])) for i in ids):\n'
                                          '                out.append("evidence id does not resolve")',
                                       'if any(not (isinstance(i, str) and ID_RX.match(i) and i in recs) for i in ids):\n'
                                       '                out.append("evidence id does not resolve")')],
    "o17_binding_epoch_not_in_schema": [("schemas/autonomy/decision-log.schema.json", '"epoch": {"type": "integer", "const": 1}', '"epoch": {"type": "integer"}')],
    "o18_bad_ids_store_error_ignored": [(L, '    except (ValueError, KeyError, TypeError):\n        return {i: "evidence store does not verify" for i in [None] + [e[0] for e in entries]}',
                                         "    except (ValueError, KeyError, TypeError):\n        return {}")],
    # H1c (H1C-DECISIONS.md C1-C5)
    "c1a_legacy_variant_dropped_records": [(L, '_schema("decision-log.schema.json", _bound(r))', '_schema("decision-log.schema.json", True)')],
    "c1b_legacy_variant_for_bound_records": [(L, '_schema("decision-log.schema.json", _bound(r))', '_schema("decision-log.schema.json", False)')],
    "c1c_legacy_variant_dropped_escalations": [(L, '_schema("escalation.schema.json", _bound(rec))', '_schema("escalation.schema.json", True)')],
    "c2a_racy_rule_dropped": [(E, "        if start - max(st.st_mtime_ns, st.st_ctime_ns) > RACY_NS:", "        if True:")],
    "c4a_pre_epoch_resolution_dropped": [(E, "and i in recs and not self._blob_ok(recs[i]) for i in ids)", "and False for i in ids)")],
    "c6a_escalation_count_check_dropped": [(G, "> ESCALATION_IDS_MAX:", "> 10 ** 9:")],
    "c7a_cited_cap_dropped": [(L, "        if len(cited_ids(rec, esc)) > evidence_store.BINDING_MAX:", "        if False:")],
}
# Expected survivors, each with the reason it cannot change observable behaviour (H1B-DECISIONS.md "Mutation results").
# H1c: b5a is no longer listed (H1C-DECISIONS.md C5 #11: it creates the log dir and lock file before raising; a test now kills it).
EQUIVALENT = {}
MODS = ["tests.test_h1b_review", "tests.test_h1_evidence", "tests.test_evidence_store", "tests.test_decision_log", "tests.test_autonomy_gate",
        "tests.test_autonomy_schemas", "tests.test_b0b_review", "tests.test_b0c_review", "tests.test_b0f_review", "tests.test_b0g_review",
        "tests.test_shadow_replay", "tests.test_h1c_review", "tests.test_direction_schema"]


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
        r = subprocess.run([sys.executable, "-m", "unittest"] + MODS, cwd=dst, capture_output=True, text=True, timeout=1800)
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
    base = tempfile.mkdtemp(prefix="h1-mut-")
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
