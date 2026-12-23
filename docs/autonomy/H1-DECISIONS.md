# H1 decisions: the evidence store wired into the gate and the decision log (B4-INTEGRATION H1-H5, AUT-30, AUT-31, AUT-32 part)

Scope: `docs/autonomy/B4-INTEGRATION.md` H1-H5, BACKLOG AUT-30 (hooks not applied), AUT-31 (pseudo evidence id) and the registry half
of AUT-32 (store root as a protected resource). Base: `<private-sha>` (0.25.10). The gate has had review passes 1-9 since
B4-INTEGRATION.md was written (passes 6-9 by the SAME model family as the author). This change has **no independent review**; it is
made reproducible instead (red tests, mutation run `scripts/h1_mutation.py`, regression table `scripts/b0i_regression.py`). No claim of
1.0, stability or vendor independence.

This document was written before the code. The "Results" sections at the end were filled in after the implementation.

## Re-derived hook points (B4-INTEGRATION.md line numbers are stale)

| B4-INTEGRATION hook | where it is now (`<private-sha>`) | applies? |
|---|---|---|
| H1 `gate(... evidence_ids=())` | `core/autonomy_gate.py:184` | yes: `evidence=` added (D1) |
| H1 `lctx = dict(ctx, roots=...)` | `core/autonomy_gate.py:194` | yes: `evidence` root added (D4) |
| H1 pseudo id `"ev-" + fingerprint[:16]` | `core/autonomy_gate.py:148` (`escalation_record`) | yes: replaced (D2, AUT-31) |
| H1 after `escalation_errors` in `build` | `core/autonomy_gate.py:203` | yes: `require_resolvable` (D1) |
| H1 `_question` | `core/autonomy_gate.py:122` | no code change; test that no question copies stored evidence (D6) |
| H2 `append(d, goal_id, build, anchor)` | `core/decision_log.py:144` | yes: `resolver=` REQUIRED (D3) |
| H2 after `record_errors(rec)` in `append` | `core/decision_log.py:167` | yes |
| H2 `verify(d, goal_id, anchor=None)` | `core/decision_log.py:206` | yes: optional `resolver=` |
| H2 `query(...)` | `core/decision_log.py:276` | yes: optional `resolver=` attaches kind + provenance; the `kit-trace` CLI is not changed (it does not know a store location; B8) |
| H3 `autonomy_check.py:27` | `core/autonomy_check.py:27` | unchanged by design (the record check stays pure; resolution is the writer's job) |
| H3 `research_exhausted(kind_of=store.kind_of)` | `core/autonomy_codes.py:49` | **no production call site exists yet** (the B7 goal loop is not built). Pinned by a test that `Store.kind_of` plugs in and an unresolvable id never counts |
| H4 protected entry | `core/data/capabilities.json` `confinement.protected` (after `checkpoint`) | yes, plus the root name `evidence` (D4) and an OS-level writability check of the store (D5) |
| H5 grounding manifest | `examples/autonomy/goal.json:11` (`ev-config-1`), `tests/test_autonomy_schemas.py` | **no goal loop exists** (B7). Pinned by a test that the example's made-up ids never satisfy a requirement against a real store; the example itself is not regenerated (it is a schema example, not a capture) |

B0B-B0K changes that affect the hooks: the descriptor is v2 and binds the whole canonical `ctx` (B0F F3), so adding a root changes
every fingerprint (as any registry edit does: the policy revision is bound too); `_roots()` refuses any root set other than the declared
one; `deployment_check(ctx)` makes a live `decide()` on a shared-uid host park by design, so every test goes through `tests/_deploy.py`.

## D1. `gate(..., evidence=Store)`: required, fail closed

Revised by H1b (H1B-DECISIONS.md B5): exactly the `Store` class is accepted (#5), and the caller's ids are resolved BEFORE the descriptor is stored, so a made-up id leaves the store unchanged (#7).

- **Options.** (a) `evidence=None` keeps today's behaviour (B4-INTEGRATION "only for tests"); (b) `evidence` required: anything that is
  not an `evidence_store.Store` -> park `gate_error`, nothing written.
- **Chosen: (b).** A default that skips resolution is a fail-open path a caller can take by forgetting one argument. Every test helper
  passes a real store (`tests/test_b0b_review.Box` owns one).
- Inside `build` (under the decision-log lock): the decision is computed, the action descriptor is stored (D2), the escalation record
  is built, then `evidence.require_resolvable(esc["evidence_ids"])`. `UnresolvedEvidence` (a `ValueError`) leaves `build`, so
  `decision_log.append` writes nothing and `gate()` returns park `gate_error` through the existing `except`; a gate-state entry opened
  in the same `build` is restored. Any store exception (corrupt index, edited blob: `put` re-verifies the store) is the same park.
- The decision itself never reads evidence: `decide()` does not take the store. So an evidence id, tainted or not, cannot change an
  outcome or a capability set (tested as an invariance property, D6).

## D2. AUT-31: the action descriptor is a stored item (option B)

- **Options** (B4-INTEGRATION.md): (A) store `canonical(desc)` (unredacted arguments persisted in the store); (B) store the redacted
  `pol.display(desc)` that the escalation record already keeps in `action`.
- **Chosen: (B).** New capture function `evidence_store.capture_action_descriptor(goal_id, item_id, action, fingerprint)`: content =
  canonical JSON `{"action": <display>, "action_fingerprint": <64 hex>}` (the fingerprint makes the item specific to the exact action;
  it is a hash, not a secret), kind `action_descriptor`, provenance `source_type: run_record`, `locator` = the item id
  (`<goal>/<step>`), `revision` = `sha256:<content hash>`, `trust: internal`, `derived_from_run` = the goal, `derived_from: []`. The id
  comes from `Store.put` (content hash); nothing formats an id by hand.
- `derived_from_run = goal` means the descriptor is **self-grounded for that goal**: it never satisfies one of the goal's evidence
  requirements (`satisfied` -> `self_grounded`) and never makes a plan-step claim clean for that goal (D7). It records what was asked,
  it is not evidence about the world.
- **Only an escalation stores and cites its descriptor** (revised during implementation, before any commit of the code; the first draft
  stored one for every decision with an action, as the pseudo id was cited before). Why: `Store.put` re-verifies the whole store and
  appends one index line per observation (AUT-35), so a descriptor per gate call makes the store grow with the number of CALLS and the
  per-call cost linear in it: quadratic over a goal, and `kit-shadow` replays up to 200000 calls through the production `gate()`.
  An escalation is the one record that MUST cite evidence (`autonomy_check.py:27`); allow/deny/park-without-question records cite the
  caller's ids only (possibly none: the schema allows an empty list for them). The action itself stays in the sidecar `action`, bound to
  the chain by `gate_record_sha256`, for every decision.
- `escalation_record(d, ..., action_evidence_id=None)`: when `d["escalate"]` and `d["action"]` are set and no well-formed
  `action_evidence_id` is given it raises `ValueError` (it no longer invents an id). Escalation semantics are unchanged: an escalation
  still cites >= 1 evidence id (`autonomy_check.py:27`), and now every one of them resolves.
- Cost: one `Store.put` per ESCALATION; every gate call resolves the ids it cites and (inside `append`) every id the goal's history
  cites, with ONE index read per call (`decision_log._bad_ids`). Linear in the store and history size per call (AUT-35, AUT-48).

## D3. `decision_log.append(..., resolver=...)`: required

Revised by H1b (H1B-DECISIONS.md B1, B3): `append` writes `evidence_binding` into every record. Only bound records must resolve (records from before that epoch are legacy), and the binding pins the store index head and the full content hashes.

- **Chosen:** `append(d, goal_id, build, anchor, resolver=None)`; `resolver is None` raises `ValueError` before anything is written
  (same pattern as the required anchor, `_check_anchor`). The resolver is anything with `require_resolvable(ids)` (the `Store`).
- Checked after `record_errors(rec)`: `rec["evidence_ids"]`, every option's `evidence_ids`, and for a gate record the escalation's
  `evidence_ids`. The existing history is verified with the resolver too: a history whose evidence no longer resolves (blob edited or
  deleted afterwards) refuses further appends (fail closed; the goal is stuck until a human repairs or accepts it).
- `verify(..., resolver=None)`: when given, one error `line N: evidence id does not resolve` per record (and `escalation line N: ...`)
  with an unresolvable id. Optional for readers: `verify` without it keeps today's output (callers that only check the chain).
- `query(..., resolver=None)`: adds `evidence: {id: {kind, observations} | None}` for every id cited by the trail and its escalations.

## D4. The store root is a protected resource (H4)

- `autonomy_policy.ROOT_NAMES` gains `evidence`; `ctx.roots` must carry exactly `log`, `checkpoint`, `agent_config` and `evidence`
  (an empty list = no store in that context, the existing "explicit none" convention; shadow replay and `credential_nag` pass `[]`).
  `gate()` overrides `roots.evidence` with the store's root, as it does for `log` and `checkpoint`, so the store it writes is the one
  the decision protects.
- `core/data/capabilities.json` `confinement.protected` gains `{"id": "evidence_store", "root": "evidence", "match": ""}`; the schema's
  root enum gains `evidence`. Effect: a Write/Edit/NotebookEdit whose RESOLVED target (realpath, case/Unicode fold, multiply-linked
  file: the B0C E3 mechanism used for the kit installation) lies in the store needs `permission_edit` (stop-list): without the grant it
  is `outside_grant`, with it a `rule_hit` question. Raw shell already holds every capability (unbounded).

## D5. "The agent cannot write the store": checked, not assumed

Revised by H1b (H1B-DECISIONS.md B2): the store path must contain no symlink, and `Store` does its I/O through the real path.

- The protected-resource rule only stops the gate's own tools. `gate()` additionally refuses (park `gate_error`) when the store root
  is missing, or when the agent identity `ctx.agent` could replace the root, its `objects/` directory, `index.jsonl` or `.lock`
  (`autonomy_policy._agent_can_replace`: owner, group, other, ACL, ancestors with the sticky-directory rule; the same rule as the
  deployment check). Where the agent and the gate share a uid, `deployment_check` already parks every live decision; with a
  separate gate uid this check is what makes "harness-only writer" an OS fact rather than a convention.
- Not done: the individual blobs are not checked one by one (they are created 0444 in a directory the agent cannot write, and
  `resolve`/`put` re-hash them anyway).

## D6. Test oracles (independent of the code under test)

- The gate runs against a REAL `Store` in a temp dir; no mock of the store anywhere in the new tests.
- The expected id of a descriptor is computed in the test from the bytes read back from `objects/<sha256>` (`"ev-" +
  sha256(bytes)[:16]`), not from the production helper.
- Made-up id (`ev-` + 16 zeros, `ev-config-1`): park `gate_error`, log/sidecar/checkpoint unchanged, gate state unchanged.
- Tampered blob (one byte flipped, mode restored): a blob the log CITES -> every later gate call parks `gate_error`, nothing written
  (append re-resolves the history); a blob nobody cites -> the next escalation parks `gate_error` (`put` re-verifies the whole store) and
  `Store.verify()` reports it, but an allow that cites nothing does not depend on it and still runs. Stated limit: a full store verify
  per gate call would cost a schema check and a hash per stored item per call.
- Redaction: a token-shaped argument (assembled at run time) of an escalated Write never appears in any blob or index byte; the stored
  descriptor JSON equals the record's `action`.
- I7: no text of a CALLER-cited item enters a gate question. The descriptor is the action the human approves, so the question shows
  it by design; `copies_evidence(question, store, esc["evidence_ids"])` is therefore only checked over the caller's ids.
- Invariance: for a fixed call, the decision (outcome, reason, capabilities, fingerprint) is identical with no caller evidence, with
  clean evidence and with tainted (`capture_http`) evidence.
- Chain: after several gate calls `verify(..., anchor, resolver)` is `[]`; deleting a blob makes it report the line.

## D7. No self-grounding and taint where plan decisions cite evidence

- `evidence_store.plan_step_errors(step, store, initial_grant, goal_id)`: `goal_id` becomes a REQUIRED argument. A claim is clean only
  if every cite is untainted AND not self-grounded for the goal (no observation with `derived_from_run == goal_id`, transitively
  through `derived_from`). A claim citing such an item gets `self_grounded: claim N cites this goal's own run output`; a step with no
  clean claim keeps `taint_only` (plus `taint_widens_grant` / `taint_composes`). So the gate's own descriptor, or anything a run of
  the goal produced from it, cannot justify a wider grant or composition.
- The gate decision does not consult evidence (D1), so there is nothing to widen there; the property is tested.

## Mutation plan (>= 8 mutants, `scripts/h1_mutation.py`)

Planned before the code: `require_resolvable` in `build` removed; pseudo id fabricated again; no store accepted; store root not added
to `lctx`; protected entry dropped; writability check skipped; `append` resolver check skipped; `verify` ignores the resolver;
self-grounding ignored. Final list and results in "Mutation results".

## Results

Implemented in `<private-sha>` on top of `<private-sha>`. Files: `core/autonomy_gate.py`, `core/decision_log.py`, `core/evidence_store.py`,
`core/autonomy_policy.py` (root name only), `core/shadow_replay.py` (passes a store), `core/data/capabilities.json`, the capabilities schema
enum, `examples/autonomy/decisions.json` (pseudo ids replaced), tests, `scripts/h1_mutation.py`.

## Changes to existing tests (stated reasons)

- `tests/test_b0b_review.Box` owns a REAL `evidence_store.Store` (`<root>/evidence`), puts it in `ctx.roots.evidence` when the kit
  declares that root, and passes it to `gate()` / `verify()` when they accept it (compat style of that file). Every gate test therefore
  runs against a real store.
- `test_autonomy_gate`, `test_decision_log`, `test_autonomy_schemas`: their gate calls pass a real store; `CTX` dicts carry
  `roots.evidence`. `test_decision_log` appends through a helper with `resolver=` a real store; the made-up option id `ev-1` is replaced
  by a real captured item in the appended bodies (the schema-only `rec()` keeps `ev-1`). `test_autonomy_gate`'s property test passes an
  `action_evidence_id` to the pure `escalation_record` builder (resolution is the writer's job, tested in `test_h1_evidence`).
- `test_evidence_store`: `plan_step_errors` gets the goal id `"g-001"` (now required); no expected result changes (the laundered run
  output is refused as before, now also as `self_grounded`).
- `test_b0f_review.F3ContextFields` gains `roots.evidence` as a bound field that changes the fingerprint; `test_b0f`, `test_b0g` (m12
  gains an install-inside-evidence-root row), `test_b0h`, `test_shadow_replay`: hard-coded root sets gain `evidence`.
- `scripts/b0i_regression.py` c02 builds its roots from `Box.ctx()` (works on both kits); `scripts/credential_nag.py` passes
  `evidence: []` when the kit declares the root.

## Failing-before evidence (recorded)

The FINAL `tests/test_h1_evidence.py`, `tests/test_b0b_review.py` and `tests/test_evidence_store.py` were copied into an export of
`<private-sha>`, then `python3 -m unittest tests.test_h1_evidence` was run: `Ran 34 tests`, `FAILED (failures=34, errors=6)`
(subtests counted): 27 of the 34 tests fail. Per property:
- H1 made-up id: `('allow', 'within_policy') != ('park', 'gate_error')` (Read) and `('park', 'rule.real_money') != ('park',
  'gate_error')` (payment) for `ev-0000000000000000`, `ev-config-1`, `ev-ffffffffffffffff`; one bad id among good ones: `'within_policy'
  != 'gate_error'`.
- H1 every cited id is a blob: `{'ev-476786270a1daf1b', 'ev-522d157e6f4019cf'} not less than or equal to {'ev-476786270a1daf1b'}`
  (the pseudo id is not in the store) for allow, deny and park.
- No store: `gate() takes no evidence store (H1 not applied)`. Agent-writable store (root, objects, index), missing root, tampered index:
  `'within_policy' != 'gate_error'`. Tampered cited blob: `('within_policy', {...}) != ('gate_error', None, None)`; tampered uncited blob
  before an escalation: `('rule.real_money', {...}) != ('gate_error', None, None)`.
- AUT-31: `'ev-dfa25f4db9014890' unexpectedly found in ['ev-dfa25f4db9014890']` (pseudo id); round trip `0 != 1` (no descriptor
  blob); redaction `False is not true` (no stored descriptor equals the action); `escalation_record` built without a stored
  descriptor: `['ev-9c9d44a3b96f79be']`; non-escalation `(['ev-b9ae912db563d3b7'], ...) != ([], [])`; self-grounded descriptor and
  the two D7 descriptor tests: `ValueError: not enough values to unpack (expected 1, got 0)` (no descriptor item exists).
- H2: `append` without a resolver and with unresolved ids in record/options/escalation: `ValueError not raised`; vanished blob:
  `KeyError` (the cited pseudo id has no blob to delete); `query(resolver=)`: `TypeError: unexpected keyword argument`.
- H4: `'permission_edit' not found in ['write_outside_workdir', 'write_workdir']` (store path, 4 targets; symlink into the store);
  registry entry missing. Two H4 tests fail for a weaker reason on the old code: `ctx.roots.evidence` is refused there, so the old gate
  parks `gate_error` (`'gate_error' != 'outside_grant'`, `'permission_edit' not found in []`); their protection property is pinned by
  mutants h1d/h1e instead.
- D7: `plan_step_errors() takes 3 positional arguments but 4 were given`; goal id not required: `TypeError not raised`.
- The 7 that pass on `<private-sha>` are controls or pins: a real caller id is accepted, an agent-uid store is refused (the deployment check
  already refuses that uid), the gate question copies no caller evidence, the chain verifies with the anchor, the decision does not
  depend on evidence, `research_exhausted` with `Store.kind_of`, the example manifest ids never satisfy a real store.

After: `python3 -m unittest tests.test_h1_evidence`: `Ran 34 tests`, `OK`.

## Mutation results

`scripts/h1_mutation.py --jobs 6` (13 mutants; modules: test_h1_evidence, test_evidence_store, test_decision_log, test_autonomy_gate,
test_autonomy_schemas, test_b0b/c/f/g_review, test_shadow_replay). Result: 12 KILLED, 1 documented equivalent, 0 survived.

| Mutant | Result | Killed by |
|---|---|---|
| h1a gate-level `require_resolvable` removed | EQUIVALENT | `append` resolves the same ids (escalation included) before writing, and `gate()` restores its state on that `ValueError` too: no observable difference. h1ag removes both and is killed |
| h1ag gate and log resolution removed | KILLED | `H1GateResolves` (made-up id, one bad id, tampered uncited blob), `H2DecisionLog` (append refuses) |
| h1f `append` resolution removed | KILLED | `H2DecisionLog.test_append_refuses_unresolved_ids_in_record_options_and_escalation` |
| h1g `append` resolver optional | KILLED | `H2DecisionLog.test_append_requires_a_resolver` |
| h1h `verify` ignores the resolver | KILLED | `H2DecisionLog` (vanished blob), `H1GateResolves.test_tampered_cited_blob_is_gate_error_on_every_later_call` |
| h1b pseudo id fabricated again | KILLED | 43 tests incl. `test_shadow_replay`, `test_b0g_review.R10OpenEntryReopened` (every escalation parks `gate_error`) |
| h1q `escalation_record` no longer refuses a missing descriptor id | KILLED | `AUT31ActionDescriptor.test_escalation_record_never_invents_an_id` |
| h1j descriptor stored for every decision | KILLED | `H1GateResolves.test_non_escalation_writes_nothing_to_the_store` (+ tampered uncited blob) |
| h1c store writability unchecked | KILLED | `H1GateResolves.test_store_the_agent_can_write_is_gate_error` (3 subtests) |
| h1d store root not in the gate's ctx | KILLED | `H4Protected.test_gate_protects_the_store_it_writes_even_if_ctx_names_another` |
| h1e protected entry dropped | KILLED | `H4Protected` (5 tests) |
| h1i self-grounding ignored | KILLED | `D7TaintAndSelfGrounding.test_gate_descriptor_cannot_justify_a_plan_step_of_its_goal` |
| h1l self-grounding not transitive | KILLED | `D7TaintAndSelfGrounding.test_self_grounding_is_transitive` |

## Regression table (results)

`scripts/b0i_regression.py --compare <export of <private-sha>> <this tree> --baseline b0i`: all 44 cases `same`, `unintended widenings: 0`
(exit 0). The table's decide() calls run with the new bound root, so fingerprints differ; outcomes, reason codes and executor
admission are identical.

## Full suite

`python3 -m unittest discover -s tests -p 'test_*.py'` on `<private-sha>`: `Ran 1194 tests`, one failure: `test_backlog` (BACKLOG source
anchors shifted by the code change; fixed in the results commit with `scripts/backlog_fix_lines.py`). `make hygiene`: 0 hits; `make
lint`: 0 findings. `make test`, `make adversarial` on the final tree: see the change's run report.

## Limits (stated)

- An edited blob that nothing cites does not stop a gate decision that cites nothing; it stops the next escalation (`put` re-verifies
  the store) and shows in `Store.verify()` (AUT-57).
- The H3/H5 hooks have no production caller until the B7 goal loop exists; `plan_step_errors` is not called by any planner yet (AUT-58).
- Per-call cost: every gate call reads the store index once and re-hashes every blob the goal's history cites; every escalation
  re-verifies the whole store (AUT-35). Not measured on a real workload.
- `kit-trace decision` does not pass a resolver (it has no store location); the backend supports it (B8, AUT-12).
- Same-family caveat: this change was written and tested by one model family and has had NO independent review.

## Review-readiness table (passes 1-9 + H1)

Rows of passes 1-9 are carried over from B0K-DECISIONS.md unchanged. Rows "10 H1" are this change (not a review pass: no review has
been run on it; same-family authorship only). Every test id below was run together in one command; the change's run report shows the result.

| Pass / class | Protecting test id(s) | Status | Outstanding assumption / owner / condition |
|---|---|---|---|
| 1 D1 precedence: grant before approval | `test_b0b_review.F3ApprovalVsAuthorization` | closed | none |
| 1 D2 single-use approval, retry by execution id | `test_b0b_review.F4SingleUseApproval`; `test_b0g_review.R1aReusableReadApproval`; `test_b0h_review.R9MutationGaps` (b, r) | closed; narrowed for read-only content-bound reads | executor uses `execution_id` as idempotency key (AUT-03/04, kit team, B7) |
| 1 D3 fail-closed gate | `test_b0b_review.A8StateFailure`; `test_b0f_review.F1DeploymentCheck.test_f1_decide_fails_closed_on_any_deployment_error` | closed | none |
| 1 D4 descriptor shown to approver | `test_b0b_review.F7Descriptor`, `test_b0b_review.F8ActionShown`; `test_b0h_review.R10ShownAndBound`; `test_b0k_review.K7ExcludeClasses` | closed for args; the excluded-path count per class is in the question (pass 9 #7) | `inputs`/`local_policy` stay in the record's `action` only (QUESTION_MAX); B5 UI shows the record |
| 1 D5/D6 sidecar + external anchor | `test_b0b_review.F5Anchor`, `test_b0b_review.F6Sidecar` | closed for the gate contract | OS ownership of log/checkpoint (AUT-01/02, host owner) |
| 1 D7 protected resources on resolved targets | `test_b0b_review.F1ProtectedResources`, `test_b0b_review.F2Confinement`; `test_b0g_review.R3SymlinkedDirectory` | closed | Grep executor symlink behaviour (AUT-51) |
| 1 D9 schema semantics | `test_b0b_review.F11Schema`, `test_b0b_review.F11Differential`; `test_b0g_review.R12SchemaModelsCredentials` | closed (schema models the new keys) | `tools`/`aliases`/`exec_profiles` envelope-only (documented) |
| 2 E1 OS-like resolution, checked open | `test_b0c_review.R1SymlinkDotDot`, `test_b0c_review.R1OpenChecked`; `test_b0h_review.R3ExecutorFileList` | closed for the contract | no executor yet (AUT-11, AUT-50) |
| 2 E2 raw shell only as simple argv | `test_b0c_review.R2ShellBinding` | closed | aliases/PATH/env unbound (AUT-36) |
| 2 E3 hardlinks / case-Unicode aliases | `test_b0c_review.R3Aliases`; `test_b0g_review.MutationGaps.test_m7_fold_check_in_cred_type_is_equivalent_today` | closed | none |
| 2 E4 approver sees the whole redacted action | `test_b0c_review.R4LongAction` | closed | none |
| 3 D0 profile binding | `test_b0d_review.F1ExecProfiles`, `test_b0d_review.F1ProfileData` | closed | none |
| 3 D1 classify and fingerprint the same object | `test_b0d_review.F2SnapshotRace` | closed | none |
| 3 D2 multiply-linked read = credentials | `test_b0d_review.F3HardlinkRead`; `test_b0h_review.R1SearchExcludesEvidence` | closed (read asks; a search member is withheld) | none |
| 3 D3 oversized actions refused | `test_b0d_review.F4Oversized` | closed | none |
| 3 D4 ASCII digit classes | `test_b0d_review.F5SchemaDigits` | closed | none |
| 4 E0 no approvable code execution from the workdir | `test_b0e_review.E0SymlinkReferentRepro`, `test_b0e_review.E0NoCodeRunningProfiles` | closed | B13 sandbox for test runs |
| 4 E1 cat/ls/wc bind the symlink referent | `test_b0e_review.E1ReaderSymlinks` | closed | none |
| 5 F1 installation writable by the agent | `test_b0f_review.F1ReviewRepro`, `test_b0f_review.F1DeploymentCheck`; `test_b0g_review.MutationGaps`, `test_b0g_review.R6HostGids`; `test_b0i_review.R3AgentCanReplace` | closed for observable facts | interpreter state (AUT-47, B7); uid truthfulness (AUT-44) |
| 5 F2 credential content detection | `test_b0f_review.F2ReviewRepro`, `test_b0f_review.F2StructuredSecondLayer`, `test_b0f_review.F2ResidualRisk`; `test_b0g_review.R4CamelCaseKeys`, `test_b0g_review.R5BareValues`, `test_b0g_review.R2BoundedScan`; `test_b0h_review.R7CodeKeyValue`; `test_b0i_review.R1CodeLiteralShapes`; `test_b0k_review.K2ParserProbes` | closed for the type rule; content layer best-effort, code KV rule narrowed with refusal tests | AUT-45 (product owner): long keys, UTF-7, values through calls, `+` concatenation, a short first tuple element, a conditional, typed constructors, plural key names |
| 5 F3 context and capability set bound | `test_b0f_review.F3ReviewRepro`, `test_b0f_review.F3ContextFields`, `test_b0f_review.F3CapabilitySetInApproval`; `test_b0g_review.R9RejectStands`, `test_b0g_review.R10OpenEntryReopened` | closed | B5 keeps `capabilities`, refuses superseded escalation ids |
| 6 #1 nag / availability | `test_b0g_review.R1aReusableReadApproval`, `test_b0g_review.R1bSearchExcludes`, `test_b0g_review.R1cLocalSafeTypes`; `test_b0h_review.R1SearchExcludesEvidence`, `test_b0h_review.R2Pruning`, `test_b0h_review.R7CodeKeyValue` | reads and searches narrowed; measured on fixed trees only | AUT-46 (product owner): kit-shadow `credential_by_type_rate` on the real workload |
| 6 #2 quadratic scan | `test_b0g_review.R2BoundedScan`; `test_b0h_review.R8HashBudget` | closed (the hash loop is bounded too) | none |
| 6 #3 symlinked directory in search | `test_b0g_review.R3SymlinkedDirectory`; `test_b0h_review.R3ExecutorFileList`; `test_b0i_review.R4OutwardMember` | closed for classification and executor guidance | AUT-51 |
| 6 #4 camelCase keys | `test_b0g_review.R4CamelCaseKeys` | closed | none |
| 6 #5 bare values | `test_b0g_review.R5BareValues` | partly closed | AUT-45 |
| 6 #6 gids | `test_b0g_review.R6HostGids` | closed for gids | AUT-44 for the uid |
| 6 #7 interpreter state | none (BACKLOG) | open | AUT-47 (kit team + host owner) |
| 6 #8 test gaps | `test_b0g_review.MutationGaps`; `test_b0h_review.R9MutationGaps` | closed (see Mutation results) | none |
| 6 #9 reject laundering | `test_b0g_review.R9RejectStands` | closed | none |
| 6 #10 open-entry ping-pong | `test_b0g_review.R10OpenEntryReopened` | closed | B5 contract |
| 6 #11 O(n²) log verify | none (BACKLOG) | open | AUT-48 (kit team) |
| 6 #12 schema weaker than validator | `test_b0g_review.R12SchemaModelsCredentials` | closed | none |
| 7 #1 search escalated on member evidence | `test_b0h_review.R1SearchExcludesEvidence` | closed | executor honours `search_file_list`/`search_admits` (AUT-50) |
| 7 #2 `.git`/`node_modules` counted | `test_b0h_review.R2Pruning` | closed (dot dirs pruned; `search_prune` reviewed per repository) | `search_prune` is a root-anchored prefix: nested `node_modules/` needs its own line (AUT-52) |
| 7 #3 rg glob mapping excluded nothing | `test_b0h_review.R3ExecutorFileList` | closed (mapping withdrawn, explicit list, real-rg test) | rg absent -> those two tests skip; executor (AUT-50) |
| 7 #4 repo-supplied safe-types file | `test_b0h_review.R4RepoSuppliedSafeTypes`; `test_b0i_review.R3AgentCanReplace` | closed (branches pinned in pass 8) | host_gids sees no runtime supplementary groups (as B0G #6) |
| 7 #5 walk-order excludes | `test_b0h_review.R5OrderIndependent` | closed | none |
| 7 #6 denylist gaps, repo-wide safe_names | `test_b0h_review.R6LocalAllowlist`, `test_b0h_review.R9MutationGaps` (n, q) | closed (allowlist as policy data) | widening the allowlist is a reviewed registry change |
| 7 #7 code identifiers counted as secrets | `test_b0h_review.R7CodeKeyValue`; `test_b0i_review.R1CodeLiteralShapes`; `test_b0k_review.K2ParserProbes` | closed for the narrowed rule; refusal tests for literals | AUT-45 residual: a secret through a call, `+` concatenation or a literal under 6 characters |
| 7 #8 unbounded hash | `test_b0h_review.R8HashBudget`; `test_b0i_review.R6ShellBudget` | closed | none |
| 7 #9 surviving mutants | `test_b0h_review.R9MutationGaps`, `test_b0h_review.R2Pruning.test_2_pruned_prefix_is_refused_by_search_admits` | closed (see Mutation results) | none |
| 7 #10 doc drift bound/shown | `test_b0h_review.R10ShownAndBound` | closed | none |
| 7 #11 blocking open on a FIFO | `test_b0h_review.R11NoBlockingOpen`; `test_b0i_review.R8NonRegularMember` | closed in the gate | executor still opens by path after `search_admits` (AUT-50: fd passing) |
| 7 #12 long keys, UTF-7 | none (BACKLOG) | open | AUT-45 (product owner) |
| 7 #13 silent park on oversize search | `test_b0h_review.R13SearchTooLarge` | closed | none |
| 8 #1 triple/paren/list literals fail-open (regression) | `test_b0i_review.R1CodeLiteralShapes`, `test_b0i_review.RegressionTable`; `test_b0k_review.K2ParserProbes` | closed (Read and search member) | AUT-45: c09 (under 6 characters), c10 (`+` concatenation) stay residual; c31 caught since pass 9 #2 |
| 8 #2 member resolved name not pinned | `test_b0i_review.R2ResolvedMemberName` | closed (m07, m10 killed) | none |
| 8 #3 agent-writability chain not pinned | `test_b0i_review.R3AgentCanReplace` | closed (m01, m02, m03, m06 killed; synthetic facts) | real second-uid behaviour unobserved (synthetic uid 65534); host_gids sees no runtime groups |
| 8 #4 outward member denied the whole search | `test_b0i_review.R4OutwardMember`; `test_b0g_review.R3SymlinkedDirectory`; `test_b0k_review.K4OutsideTarget` | closed | an explicit target outside the roots still walks (AUT-54, kit team) |
| 8 #5 unreadable member parked the search | `test_b0i_review.R5UnreadableMember`; `test_b0k_review.K5Eperm` | closed for files | an unreadable directory still parks (AUT-56, kit team) |
| 8 #6 fresh budget per shell operand | `test_b0i_review.R6ShellBudget` | closed | none |
| 8 #7 `credential_by_type_rate` validity | none (BACKLOG) | open | AUT-53 (kit team, shadow work): compute through `confine()` |
| 8 #8 `isfile` guard in `search_admits` untested | `test_b0i_review.R8NonRegularMember` | closed (m09 killed) | executor opens by path (AUT-50) |
| 8 #9 sql/csv/tsv allowed repo-wide | `test_b0i_review.R9DataDumps` | closed (prefix only) | widening `forbidden_repo_wide` back is a reviewed registry change |
| 8 #10 explicit target not identity-bound | `test_b0i_review.R10BoundRealpath`; `test_b0k_review.K1HardlinkedTarget`, `test_b0k_review.K6TamperedReals` | closed for realpath + single link, file targets only (pass 9 #1; not dev/ino, not content) | a rewrite of the same path after approval is not bound |
| 8 #11 file-list file target, allowlist pattern check | `test_b0i_review.R11ListAndAllowlist` | closed (m11, m15 killed) | none |
| 8 #12 `Grep path=/` walks the host | none (BACKLOG) | open | AUT-54 (kit team) |
| 8 #13 fullwidth/NFKC path patterns | none (BACKLOG) | open | AUT-55 (kit team) |
| 9 #1 hardlink replaces an approved target; directory replaced by a hardlinked file | `test_b0k_review.K1HardlinkedTarget`; `test_b0i_review.RegressionTable` (c35, c36) | closed (M18 reverted and k1b killed) | a single-link file renamed over the approved path is admitted (content/inode not bound); the AUT-50 window |
| 9 #2 unterminated openers fail open; other parser forms | `test_b0k_review.K2ParserProbes`; `test_b0i_review.RegressionTable` (c31, c37-c44); `test_b0i_review.R1CodeLiteralShapes` | closed for the listed forms (k2a-k2h killed) | AUT-45 (product owner): p07 short first tuple element, p08 conditional, p14/p15 typed constructors, plural key names (`API_KEYS`) |
| 9 #3 key-name lists ask | none (accepted cost) | accepted, no code change | measured: the same 8 code files of this repository before and after B0I (R9); see B0K-DECISIONS.md "#3" |
| 9 #4 approved outside search silently empty (M17), list pruning (M16) | `test_b0k_review.K4OutsideTarget` | closed (M16, M17 killed) | none |
| 9 #5 EPERM untested (M11) | `test_b0k_review.K5Eperm` | closed (M11 killed) | none |
| 9 #6 forged `search_reals` trusted | `test_b0k_review.K6TamperedReals` | contract stated (AUT-50); tampered/absent field admits nothing | a forged entry equal to the new realpath is trusted: the decision is not integrity-bound at the executor seam (AUT-50, kit team) |
| 9 #7 exclusions merged with sensitive | `test_b0k_review.K7ExcludeClasses` | closed (counts per class in the question and decision; k7a-k7c killed) | the executor must relay `exclude_counts` to the agent (AUT-50) |
| 9 #8 absent-field test used an empty list | `test_b0k_review.K6TamperedReals` | closed (key popped, empty, None, string, other path, non-strings) | none |
| 9 #9 unreadable directory parks | none (BACKLOG) | open | AUT-56 (kit team) |
| 10 H1 (AUT-30) a made-up or vanished evidence id is refused at write time | `test_h1_evidence.H1GateResolves`, `test_h1_evidence.H2DecisionLog` | closed (h1ag, h1f, h1g, h1h killed; h1a documented equivalent) | an edited blob nobody cites stops only the next store write and `Store.verify()` (AUT-57, kit team) |
| 10 H1 (AUT-31) pseudo id replaced by a stored `action_descriptor` | `test_h1_evidence.AUT31ActionDescriptor` | closed (h1b, h1q, h1j killed) | descriptor stored for escalations only (D2 cost rule) |
| 10 H1 (AUT-32 part) store root protected and not replaceable by the agent identity | `test_h1_evidence.H4Protected`; `test_h1_evidence.H1GateResolves` (writable, agent-owned, missing root); `test_b0f_review.F3ContextFields` | closed for the gate's tools and the observable facts (h1c, h1d, h1e killed) | no separate-uid writer exercised; synthetic agent uid 65534 (AUT-32, host owner) |
| 10 H1 D7 taint and self-grounding where plan steps cite evidence | `test_h1_evidence.D7TaintAndSelfGrounding`; `test_evidence_store.G_Taint`, `test_evidence_store.C_NoSelfGrounding` | closed for the pure checker (h1i, h1l killed) | no planner calls `plan_step_errors` yet (AUT-58, B7) |
| 10 H1 decision independent of cited evidence | `test_h1_evidence.D7TaintAndSelfGrounding.test_gate_decision_does_not_depend_on_cited_evidence` | closed (property over 4 calls x 4 evidence sets) | none |
| 10 H1 chain + anchor still verify; shadow replay through the production gate | `test_h1_evidence.H2DecisionLog.test_chain_still_verifies_with_the_anchor_after_gate_calls`; `test_decision_log.GateWritesTheLog`; `test_shadow_replay.Chains` | closed | per-call cost now includes resolution (AUT-35, AUT-48) |
| 10 H3/H5 `kind_of` and the grounding manifest against a real store | `test_h1_evidence.H3H5` | pinned only | no production call site until B7 (AUT-58) |

Result of the combined run (89 ids, one `python3 -m unittest` command): `Ran 310 tests`, `OK`.
