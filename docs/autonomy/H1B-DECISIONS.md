# H1b decisions: fixes for review pass 10 of the H1 evidence-store integration (0.25.11)

Scope: the findings of review pass 10 on H1 + AUT-31 (`<private-sha>` -> `<private-sha>`). That review was done by a model from the SAME family as
the author. It is weaker evidence than a review by another vendor, and nothing in this change is vendor-independent. Base: origin/main
`<private-sha>` (0.25.12). This document was written before the code. The sections after "Results" were filled in after the implementation.
No new features: every change below closes a finding or states it.

Finding numbers are the review's: #1 HIGH (availability), #2 HIGH (evidence integrity, deployment-config dependent), #3 and #4 MEDIUM,
#5-#12 LOW. #8 and #12 go to BACKLOG (AUT-59, AUT-60) with no code.

## B1. #1: an upgrade bricks every goal log that already cites a pre-H1 pseudo id

Before 0.25.11 the gate cited `ev-<fingerprint[:16]>` for every decision with an action. That id was never in a store. Since 0.25.11
`append` verifies the whole history with the resolver, so the first such record fails, every append is refused, and every gate call
on that goal parks `gate_error` for good.

- **Options.**
  (a) **Epoch marker on records.** From this release, every record `append` writes carries a new field, `evidence_binding`. Only
      records that carry it must resolve. Records without it (written before the epoch) are verified as before: chain, schema,
      sidecar digest and anchor, but their ids are not resolved, because they never were store ids.
  (b) **Documented one-way migration.** The old log stays refused. The upgrader closes every open goal and starts a new log.
- **Chosen: (a).** (b) turns every in-flight goal into a manual human task, and the refusal reads as `gate_error` with no hint at
  the cause. (a) keeps old goals running. The rule after the epoch is as strict as before.
- **No silent weakening after the epoch, shown by these rules (each one tested; before it see the H1c correction below):**
  - `append` itself writes `evidence_binding`. It is added to the record after `build` returns, so a caller cannot leave it out.
  - **Monotone:** once a record in a goal's log carries `evidence_binding`, every later record must carry it too. A record without
    it after a bound record is a `verify` error ("no evidence binding after the epoch"), so `append` refuses.
  - The marker is inside the hash chain, and the chain head is in the external checkpoint. Removing a marker means rewriting the
    chain and the checkpoint together, which already defeats everything the log protects (AUT-01/02).
  - An escalation sidecar line counts as bound when its decision record is bound (the decision carries the sidecar's digest). A
    sidecar line with no decision is already an error.
- **What the upgrader must do (CORRECTED by H1c, H1C-DECISIONS.md C1/C4):** on 0.25.13 "nothing" was FALSE for 0.25.10 logs citing a
  caller id such as `ev-config-1` (the tighter id schema bricked them); 0.25.13 also stopped resolving 0.25.11/0.25.12 store ids. From
  0.25.14: unbound records use the pre-H1b id schema, and pre-epoch ids the store index holds are resolved again. Approvals void.
- **Test:** a fixture log written by the pre-H1 kit (`<private-sha>`, 0.25.10), `tests/fixtures/h1b-legacy-log/`, with an allow, an
  escalation and a deny, each citing a pseudo id. On it, the new kit gives `verify(resolver) == []`, a Read is `allow`, a new escalation
  is logged with a binding, and the "after the epoch" rules still bite: removing a later blob is reported, and a later record whose
  binding was stripped is reported, even after the chain and checkpoint are recomputed.

## B2. #2: a store path through a symlinked ancestor passes the D5 check

`store_errors` checked `realpath(root)` with a lexical ancestor walk, and `islink` looked only at the last component. `Store` itself did
its I/O through `abspath(root)`, which keeps the symlinks. With `pub/` mode 0777 and `pub/link -> real store`, the agent can repoint
`pub/link` at a directory it owns, holding a forged index and blobs. A forged id then resolves.

- **Options.** (a) Walk both the lexical chain and the real chain, and refuse when any lexical component is a symlink in a writable
  directory. (b) `Store.__init__` sets `root = realpath(root)`, so all I/O goes through the real path, which is the path that was
  checked. `store_errors` refuses any store whose given path differs from its realpath, meaning a symlink anywhere in the chain.
- **Chosen: (b), as the brief states.** It is a small diff with one rule. Refusing every symlink is stricter than needed: a symlink in
  a directory only root can write would be safe. The deployer gives the real path (stated in DEPLOYMENT.md D5).
- `Store.given` keeps `abspath(root)`. `Store.root` is the realpath. `store_errors` returns "evidence store path passes through a
  symlink" when `realpath(given) != given` or `root != given`.
- **Limit:** a path that is symlink-free at check time can still be swapped later only if an ancestor is agent-writable, and the
  existing ancestor check refuses that. Bind mounts are not observed (DEPLOYMENT.md D1).
- **Tests:** a symlinked root, a symlinked ancestor inside a 0777 directory (the review's P1c), and the forged-store swap. The review's
  mutants r05 (symlink check dropped) and r16 (no realpath) are re-expressed on the new code and must be KILLED.

## B3. #3: "resolves" only checked one index line and its blob

`_require` accepted any id that had an index line and a blob with the matching hash. A well-formed line with a wrong `prev_sha256` was
still citable.

- **Chosen:**
  - **The read path verifies the index.** `require_resolvable`, `resolve`, `put` and the binding check all read the index through
    one verified snapshot: the chain (`prev_sha256`), canonical form, item schema and cross-field rules, and one kind and content hash
    per id across lines. Any error refuses every id. `UnresolvedEvidence` carries no ids then, which is the "all of them" case.
  - **Incremental, keyed by the verified prefix.** The snapshot caches the byte length and sha256 of the index prefix it has already
    verified. The next read hashes that prefix again (cheap) and parses and validates only the new lines. A change anywhere in the
    prefix forces a full re-verify. The cache lives in the `Store` object, so a new process verifies everything once.
  - **Anchored head and full hashes in the record.** `evidence_binding = {epoch: 1, index_lines, index_head, content_sha256: [...]}`.
    `index_head` is the sha256 of the last index line at write time (null for an empty index). `content_sha256` holds the FULL content
    hash of every id the record, its options and its escalation cite, and the id is its 16-hex prefix. `verify(resolver)` checks for
    every bound record that the index still has `index_lines` lines, that line `index_lines` still hashes to `index_head`, that the
    bound hashes are exactly the cited ids, and that each one resolves to that full hash. The decision log's chain and external
    checkpoint thus anchor the store's index prefix: a rewritten and re-chained store index is detected.
- **Option not taken:** a separate checkpoint for the store index. It would add a second anchor to manage. The decision log already has
  one, and every bound record pins the store head.
- **Tests:** the review's P5b (a chain-broken line plus a matching blob is refused: gate, `require_resolvable`, `resolve`); a store
  index rewritten and re-chained after a bound record (the binding reports it); a bound hash that differs from the store's (reported).

## B4. #4: the agent drives store size and cost

- **Descriptor cap:** `DESCRIPTOR_MAX = 16384` bytes of canonical UTF-8 JSON. Above it, the stored descriptor is
  `{action_bytes, action_fingerprint, action_omitted: true, action_sha256}`. `action_sha256` is the sha256 of the canonical UTF-8 JSON
  of the redacted action, which the escalation record keeps in full in `action` (bound to the chain by `gate_record_sha256`). So one
  escalation stores at most about 16 KiB, whatever the arguments.
- **UTF-8:** descriptors are written with `ensure_ascii=False` (an `é` is 2 bytes, not the 6 of `é`). A string that cannot be
  encoded (a lone surrogate) falls back to the ASCII-escaped form, so no action fails on encoding.
- **Incremental verify:** `put` verifies through the cached snapshot (B3). It still checks every blob, but a blob already hashed is
  re-hashed only when its `fstat` identity (device, inode, size, mtime_ns, ctime_ns) changed. An edit changes `ctime`, and only the
  clock owner can forge `ctime`. So an edited uncited blob still stops the next escalation (the H1 test is unchanged). The cost per
  call is one `fstat` per item, with no re-hash and no schema validation of old lines. `Store.verify()` stays a full verify.
  **CORRECTED by H1c (C2):** the ctime claim is false on coarse-timestamp kernels (a same-size write in the same tick kept the identity);
  0.25.14 caches an identity only when its mtime and ctime are more than 2 s older than the hash start (git's racy rule).
- **Limit:** the decision log sidecar still holds the full redacted action of each escalation, up to the B0D action-size refusal.
  `put` stays linear in the item count (one `fstat` each). It is not measured on a real workload (AUT-35).
- **Tests:** a 260000 `é` escalation stores at most `DESCRIPTOR_MAX` bytes; a small descriptor is UTF-8; a second `put` does not
  re-validate old index lines (counted with a spy on the item check).

## B5. LOW findings in scope

- **#5 store type:** `store_errors` and `decision_log._check_resolver` require `type(x) is evidence_store.Store`. A subclass, a
  `MagicMock(spec=Store)` or a duck type gives `gate_error` and an `append` ValueError. `verify`/`query` with such a resolver report
  one error. Test: a mock, a subclass whose `require_resolvable` does nothing, and a duck type. Mutant r06 must be KILLED.
- **#6 corrupt index in verify/query:** `_bad_ids` catches `(ValueError, KeyError, TypeError)`. A resolver failure that names no ids
  marks every bound record. Test: `{}` appended to `index.jsonl` gives errors from `verify(resolver)` and `query(resolver)`, not a
  crash. Mutant r09 must be KILLED.
- **#7 nothing written on a made-up id:** the gate resolves the CALLER's ids before it stores the descriptor. A made-up id leaves the
  store byte-identical. Test: snapshot of the store directory. A re-escalation of the same action still adds one observation line
  (stated: an observation per escalation, not per call).
- **#9 schema:** `evidence_ids` in `escalation.schema.json` and `decision-log.schema.json` (the record and its options) use the store's
  id pattern `^ev-[0-9a-f]{16}(?!\n)$` and `maxItems: 64`. `schema_check` gains `maxItems`. `examples/autonomy/goal.json` and the goal
  schema are NOT changed (AUT-58: regenerated from a real capture with B7). The new `evidence_binding` is in the decision-log schema.
- **#10 docs:** a REJECTED entry is voided along with approvals by the 0.25.11 fingerprint change. `roots.evidence` (the store's real
  path) is bound into the fingerprint, so a store path that changes per run voids approvals on every run. Stated in DEPLOYMENT.md D5
  and CHANGELOG.
- **#11 no O_NOFOLLOW:** blobs are opened relative to an `objects/` directory fd with `O_NOFOLLOW` (the directory too), and must be
  regular files. The index is opened with `O_NOFOLLOW`. A planted symlink makes a blob unresolvable, which fails closed.

## B6. Not in this change (BACKLOG)

- **#8** `verify` checks that ids resolve, not that an escalation's descriptor has kind `action_descriptor` and the record's fingerprint
  -> AUT-59 (kit team; condition: `verify(resolver)` checks kind and embedded fingerprint, with a test).
- **#12** 64-bit id prefix: a birthday collision (about 2^32 agent-chosen descriptors) gives `gate_error` for that escalation -> AUT-60
  (kit team; condition: longer ids or a full-hash lookup, decided with the threat model).

## Mutation plan (before the code)

The H1 mutants (`scripts/h1_mutation.py`) are re-expressed on the new code. The review's r05, r06, r09 and r16 are added. New mutants
for #1-#4 (at least 8): the epoch check skips bound records too; the monotone rule dropped; append writes no binding; the head check
dropped; the hash check against the binding dropped; the chain check on the read path dropped; the cache ignores a changed prefix;
the descriptor cap removed; the stat-cache key ignores ctime; caller ids resolved after the put. Every non-equivalent mutant must be
KILLED.

## Results

Implemented in `<private-sha>` on top of the design commit `<private-sha>` (base `<private-sha>`). Files: `core/evidence_store.py`, `core/decision_log.py`,
`core/autonomy_gate.py`, `core/schema_check.py` (`maxItems`), `schemas/autonomy/{escalation,decision-log,direction}.schema.json`, tests,
`tests/fixtures/h1b-legacy-log/`, `scripts/h1_mutation.py`, `Makefile` (`make adversarial` runs `tests.test_h1b_review`).

Deviations from the design, decided during implementation:
- `verify` applies the monotone epoch rule WITHOUT a resolver too. It is a property of the chain and needs no store. Every bound record
  (from the first bound one on) is checked against the store as one batch, `Store.check_bindings`, against one verified snapshot.
- `Store.verify()` also reports one id stored with two kinds or contents (the read path refuses it; before, only `put` checked it).
- The unused `Store._records` helper was removed. Everything reads through the verified snapshot.

## Changes to existing tests (stated reasons)

- `tests/test_decision_log.py`: the schema-only stand-in `ev-1` becomes `SCHEMA_ID = "ev-0123456789abcdef"` (#9: the record schema
  now uses the store's id pattern). The real-store mapping is unchanged.
- `tests/test_autonomy_schemas.py`: the schema-only escalation fixture cites `ev-0123456789abcdef` instead of `ev-config-1` (#9).
- `tests/test_direction_schema.py` and `docs/autonomy/DIRECTION.md`: the direction proposal must keep the decision-log fields as
  identical copies (`DecisionLogMapping`). So `schemas/autonomy/direction.schema.json` gets the same `evidence_ids` pattern and bound and
  the optional `evidence_binding`, and the example's made-up ids `ev-charter-1`, `ev-roadmap-1`, `ev-usage-7` become
  `ev-0000000000000c01`, `ev-0000000000000a01`, `ev-0000000000000b07`. No rule of the direction proposal changes.
- No assertion of an existing test was weakened. `test_h1_evidence.test_tampered_uncited_blob_stops_the_next_store_write` and
  `test_tampered_index_is_gate_error` are unchanged and still pass.

## Failing-before evidence (recorded)

The FINAL `tests/test_h1b_review.py` and the fixture were copied into an export of `<private-sha>` (0.25.12), then
`python3 -m unittest tests.test_h1b_review` was run: `Ran 25 tests`, `FAILED (failures=25)` (subtests counted), **0 errors**. 21 of the 25
tests fail, each on its own assertion:
- #1: `Lists differ: ['line 1: evidence id does not resolve', ...] != []` (legacy verify); `('park', 'gate_error') != ('allow',
  'within_policy')` (a Read on the legacy goal); `the upgraded kit refuses every call on a goal whose log holds a pre-H1 record`;
  `append refused on a goal whose log holds pre-H1 records`; `a record written after the upgrade carries no evidence binding`; `no
  binding written after the epoch`.
- #2: `[] is not true : a store reached through an agent-writable symlink passes D5`; `a forged id resolves through a re-pointed
  symlink` (the forged item is printed).
- #3: `an index line that breaks the chain still resolves`; `False is not true : []` (a rebuilt index is not detected); `no binding
  written` (two binding edits); `a cached prefix hides an in-place edit` (on 0.25.12: a chain-broken line 2 still resolves).
- #4: `1561178 not less than or equal to 20480 : one escalation stored 1561178 bytes`; `b'caf\xc3\xa9' not found in
  b'...caf\\u00e9...'`; `12 not less than or equal to 2 : put re-validated 12 index lines`.
- #5: `[] is not true : a look-alike store passes store_errors` (MagicMock, no-op subclass); `ValueError not raised` (duck-typed
  resolver). #6: `verify/query crashed on a corrupt index: KeyError('evidence_id')`. #7: the store snapshot differs (one index line and
  one blob added). #9: `ev-config-1 accepted` (escalation, record, option). #11: `a planted symlink blob resolves`.
- The 4 that pass on `<private-sha>` are pins: the fixture really is a pre-H1 log (precondition), a symlinked ROOT was already refused (the old
  `islink`), a symlink-free real path works (control), and an edited uncited blob with its mtime restored still stops the next put (on
  0.25.12 `put` re-hashed every blob; this pins the stat-cache key, mutant b4c).

After: `python3 -m unittest tests.test_h1b_review`: `Ran 25 tests`, `OK`.

## Mutation results

`scripts/h1_mutation.py --src <scratch git copy of <private-sha>> --jobs 11` (34 mutants; modules: test_h1b_review, test_h1_evidence,
test_evidence_store, test_decision_log, test_autonomy_gate, test_autonomy_schemas, test_b0b/c/f/g_review, test_shadow_replay).
Result: **34 mutants, 33 KILLED, 1 documented equivalent (b5a), 0 survived.** The 13 H1 mutants are re-expressed on the new code. h1a, documented as equivalent in H1, is now KILLED, because the gate's check runs before the store write (#7). The review's r05, r06, r09 and r16 SURVIVED on 0.25.11 and are KILLED here. There are 17 new mutants for #1-#4 and the LOW fixes (b1a-b11a). r06 is killed by the direct `store_errors` assertion: in the gate path, `append`'s own type check would refuse the look-alike anyway.

| Mutant | Result | Killed by (first tests) |
|---|---|---|
| h1a_gate_resolution_removed | KILLED | `R7NothingWritten.test_made_up_caller_id_leaves_the_store_unchanged` |
| h1ag_gate_and_log_resolution_removed | KILLED | `Mapping.test_01_shapes_per_profile`; `Mapping.test_03_equivalence_with_decide`; `Mapping.test_04_reask_is_gate_open` |
| h1f_append_resolution_removed | KILLED | `Mapping.test_01_shapes_per_profile`; `Mapping.test_03_equivalence_with_decide`; `Mapping.test_04_reask_is_gate_open` |
| h1g_append_resolver_optional | KILLED | `H2DecisionLog.test_append_requires_a_resolver` |
| h1h_verify_ignores_resolver | KILLED | `R1LegacyLog.test_after_the_epoch_a_vanished_blob_is_still_reported`; `R3IndexVerifiedOnRead.test_binding_must_match_the_resolved_items`; `R3IndexVerifiedOnRead.test_rechained_store_index_is_detected_by_the_binding` |
| h1b_pseudo_id_fabricated_again | KILLED | `Mapping.test_01_shapes_per_profile`; `Mapping.test_03_equivalence_with_decide`; `Mapping.test_04_reask_is_gate_open` |
| h1q_escalation_record_invents_nothing_check_off | KILLED | `AUT31ActionDescriptor.test_escalation_record_never_invents_an_id` |
| h1j_descriptor_stored_for_every_decision | KILLED | `H1GateResolves.test_non_escalation_writes_nothing_to_the_store`; `H1GateResolves.test_tampered_uncited_blob_stops_the_next_store_write` |
| h1c_store_writability_unchecked | KILLED | `H1GateResolves.test_store_the_agent_can_write_is_gate_error` |
| h1d_store_root_not_in_gate_ctx | KILLED | `H4Protected.test_gate_protects_the_store_it_writes_even_if_ctx_names_another` |
| h1e_protected_entry_dropped | KILLED | `H4Protected.test_gate_protects_the_store_it_writes_even_if_ctx_names_another`; `H4Protected.test_registry_names_the_store`; `H4Protected.test_resolved_target_symlink_into_the_store` |
| h1i_self_grounding_ignored | KILLED | `D7TaintAndSelfGrounding.test_gate_descriptor_cannot_justify_a_plan_step_of_its_goal` |
| h1l_self_grounding_not_transitive | KILLED | `D7TaintAndSelfGrounding.test_self_grounding_is_transitive` |
| r05_symlink_check_dropped | KILLED | `R2SymlinkedStorePath.test_symlinked_ancestor_in_a_writable_directory_is_refused`; `R2SymlinkedStorePath.test_symlinked_root_is_refused` |
| r06_store_type_loosened | KILLED | `R5StoreType.test_look_alike_stores_are_refused` |
| r09_bad_ids_fail_open | KILLED | `R6CorruptIndex.test_verify_and_query_report_a_corrupt_index` |
| r16_store_root_not_realpath | KILLED | `R2SymlinkedStorePath.test_repointed_link_cannot_make_a_forged_id_resolve` |
| b1a_epoch_never_starts | KILLED | `R1LegacyLog.test_after_the_epoch_a_vanished_blob_is_still_reported`; `R3IndexVerifiedOnRead.test_binding_must_match_the_resolved_items`; `R3IndexVerifiedOnRead.test_rechained_store_index_is_detected_by_the_binding` |
| b1b_monotone_rule_dropped | KILLED | `R1LegacyLog.test_unbound_record_after_a_bound_one_is_refused` |
| b1c_append_writes_no_binding | KILLED | `R1LegacyLog.test_after_the_epoch_a_vanished_blob_is_still_reported`; `R1LegacyLog.test_append_writes_the_binding_itself`; `R3IndexVerifiedOnRead.test_binding_must_match_the_resolved_items` |
| b1d_append_accepts_a_caller_binding | KILLED | `R1LegacyLog.test_append_writes_the_binding_itself` |
| b3a_head_check_dropped | KILLED | `R3IndexVerifiedOnRead.test_rechained_store_index_is_detected_by_the_binding` |
| b3b_content_hash_check_dropped | KILLED | `R3IndexVerifiedOnRead.test_binding_must_match_the_resolved_items` |
| b3c_cited_ids_check_dropped | KILLED | `R3IndexVerifiedOnRead.test_binding_must_match_the_resolved_items` |
| b3d_read_path_ignores_chain | KILLED | `R3IndexVerifiedOnRead.test_chain_broken_line_is_not_citable`; `R3IndexVerifiedOnRead.test_in_place_edit_of_a_verified_prefix_is_verified_again` |
| b3e_cache_ignores_prefix_change | KILLED | `StoreIntegrity.test_edited_index_line_breaks_verify_and_blocks_append`; `R3IndexVerifiedOnRead.test_in_place_edit_of_a_verified_prefix_is_verified_again` |
| b4a_descriptor_cap_removed | KILLED | `R4StoreGrowth.test_large_descriptor_is_capped` |
| b4b_descriptor_ascii | KILLED | `R4StoreGrowth.test_descriptor_is_utf8`; `R4StoreGrowth.test_large_descriptor_is_capped` |
| b4c_stat_cache_ignores_ctime | KILLED | `R4StoreGrowth.test_edited_uncited_blob_still_stops_the_next_put` |
| b4d_put_skips_blob_check | KILLED | `R4StoreGrowth.test_edited_uncited_blob_still_stops_the_next_put`; `H1GateResolves.test_tampered_uncited_blob_stops_the_next_store_write` |
| b5a_append_resolver_type_loosened | EQUIVALENT | documented equivalent: append verifies the history first, and verify's own type check refuses the resolver, so append still raises ValueError and writes nothing; b5b (both loosened) is KILLED |
| b5b_append_and_verify_resolver_type_loosened | KILLED | `R5StoreType.test_append_refuses_a_duck_typed_resolver` |
| b7a_caller_ids_resolved_after_put | KILLED | `R7NothingWritten.test_made_up_caller_id_leaves_the_store_unchanged` |
| b11a_blob_follows_symlinks | KILLED | `R11NoFollow.test_symlinked_blob_does_not_resolve` |


## Regression table (results)

`scripts/b0i_regression.py --compare <export of <private-sha>> <export of <private-sha>> --baseline b0i`: all 44 cases `same`, `unintended
widenings: 0` (exit 0). The store's real path equals its absolute path in the table's temp dirs, so the fingerprints do not move.

## Nag measurement (results)

`scripts/credential_nag.py --search --json`, run with the kit of `<private-sha>` (before, an export) and of `<private-sha>` (after, an export), on
the fixed B0G trees (web 65 files, cms 97, worker 8, each with and without its per-repository file) and on this checkout (333 tracked
files). Measurement only:

| Tree | Reads before | Reads after | Whole JSON (apart from the kit path) |
|---|---|---|---|
| web, no / with per-repo file | 50/65, 5/65 | 50/65, 5/65 | identical |
| cms, no / with per-repo file | 74/97, 5/97 | 74/97, 5/97 | identical |
| worker, no / with per-repo file | 4/8, 2/8 | 4/8, 2/8 | identical |
| pin-kit at `<private-sha>`, no per-repo file | 154/333 | 154/333 | identical |

H1b does not touch the credential rule, so this only shows no side effect. These are fixed trees, not the real workload (AUT-46, AUT-53).

## Limits (stated)

- Same-family caveat: the review and this change are by one model family. Nothing here is vendor-independent.
- Legacy records (before the epoch) are verified for chain, schema, sidecar and anchor only. Their ids are not resolved, by design (B1).
- Someone who can rewrite the log AND its checkpoint can strip bindings. That is the existing AUT-01/02 exposure, not a new one.
- `put` stays linear in the number of stored items (one `fstat` per blob). Every read re-hashes the index bytes, but parses and
  validates only the new lines. Not measured on a real workload (AUT-35).
- The stat cache trusts `ctime`: CORRECTED by H1c (C2): on 0.25.13 a same-uid writer could also beat it inside one timestamp tick,
  without the clock. 0.25.14 applies git's racy rule; setting the clock back (root) still defeats it.
- The decision log's escalation sidecar still keeps the full redacted action, up to the B0D action-size refusal. Only the STORE copy is
  capped.
- A symlink in a directory only root can write is refused too (stricter than needed). The deployer must give the real path.
- Reads of the index take no lock. A concurrent `put` from another process can make a read see a torn last line, which fails closed
  (`gate_error` for that call), as before.
- A log written by 0.25.13 cannot be appended to by 0.25.12 or earlier (`unexpected field`, then `gate_error`; checked by running the
  0.25.12 export on a 0.25.13 log). There is no downgrade path.
- #8 and #12 are open (AUT-59, AUT-60). `examples/autonomy/goal.json` and the goal schema still use `ev-config-1` (AUT-58).

## Review-readiness table: row group "11 H1b"

Rows for passes 1-9 and "10 H1" are in H1-DECISIONS.md and B0K-DECISIONS.md, unchanged. Group 11 rows are the fixes for review pass 10
(same model family as the author).

| Pass / class | Protecting test id(s) | Status | Outstanding assumption / owner / condition |
|---|---|---|---|
| 11 H1b #1 legacy log bricked by the upgrade | `test_h1b_review.R1LegacyLog` | closed (b1a, b1b, b1c, b1d killed) | legacy ids never resolve (by design); log + checkpoint rewrite (AUT-01/02) |
| 11 H1b #2 symlinked ancestor passes D5, store swappable | `test_h1b_review.R2SymlinkedStorePath`; `test_h1_evidence.H1GateResolves` | closed (r05, r16 killed) | bind mounts not observed (DEPLOYMENT.md D1); synthetic agent uid 65534 |
| 11 H1b #3 chain-broken index line citable; head not anchored | `test_h1b_review.R3IndexVerifiedOnRead` | closed (b3a-b3e killed) | none |
| 11 H1b #4 agent-driven store size and cost | `test_h1b_review.R4StoreGrowth` | closed for the store (b4a-b4d killed) | sidecar keeps the full action; `put` linear in item count (AUT-35) |
| 11 H1b #5 look-alike stores accepted | `test_h1b_review.R5StoreType` | closed (r06, b5b killed; b5a: H1c decided NOT equivalent, killed) | none |
| 11 H1b #6 corrupt index crashes verify/query | `test_h1b_review.R6CorruptIndex` | closed (r09 killed) | none |
| 11 H1b #7 descriptor written on a refused call | `test_h1b_review.R7NothingWritten` | closed (b7a, h1a killed) | a re-escalation still adds one observation line (stated) |
| 11 H1b #9 schema looser than the code | `test_h1b_review.R9SchemaIds`; `test_direction_schema.DecisionLogMapping` | closed for escalation, decision-log, direction | goal schema/example (AUT-58) |
| 11 H1b #10 rejections voided, per-run store path | none (docs: DEPLOYMENT.md D5, CHANGELOG 0.25.13) | documented | none |
| 11 H1b #11 no O_NOFOLLOW | `test_h1b_review.R11NoFollow`; `test_h1c_review.C5NoFollow` | closed for blobs (b11a); index and `objects/` tested in H1c (o09, o10 killed) | none |
| 11 H1b #8 verify does not check what an id resolves to | none (BACKLOG) | open | AUT-59 (kit team) |
| 11 H1b #12 64-bit id prefix | none (BACKLOG) | open | AUT-60 (kit team) |

Result of the combined run (the 11 ids above, one `python3 -m unittest` command): `Ran 39 tests`, `OK`.
