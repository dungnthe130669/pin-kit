# B4 integration: proposed hook points

**Status (0.25.11): applied by H1.** The hook points below were re-derived against `<private-sha>` and applied, with the deviations stated in
`docs/autonomy/H1-DECISIONS.md` (store required, not optional; descriptor stored for escalations only; H3/H5 have no production call
site yet). The text below is the original B4 proposal, kept unchanged for reference; its line numbers are stale.

B4 ships `core/evidence_store.py` as a new module. The files that would consume it (`core/autonomy_gate.py`, `core/decision_log.py`,
`core/autonomy_check.py`, `core/data/capabilities.json`) are under independent review and are **not edited** by B4. This file lists the
exact change a later brief should make. Line numbers are against `<private-sha>` (these files are unchanged at `<private-sha>`); re-read them before editing.

## Resolver API (in `core/evidence_store.py`)

- `Store(root).resolve(evidence_id) -> item | None`: None for a malformed id, an unknown id, or a blob that is missing or no longer
  matches its hash.
- `Store(root).require_resolvable(ids)`: raises `UnresolvedEvidence` (a `ValueError`; `.ids` lists the bad values) unless every id
  resolves. A bare string is refused (it is not a list of ids).
- `Store(root).kind_of(evidence_id) -> kind | None`: the `kind_of` lookup `autonomy_codes.research_exhausted` already expects.
- `Store(root).is_tainted(evidence_id) -> bool`, `justification_errors(claims, store)`, `plan_step_errors(step, store, grant)`.

## H1. `core/autonomy_gate.py`

| where | today | proposed change |
|---|---|---|
| `:135` `def gate(call, *, step_id, ..., evidence_ids=())` | evidence ids are free strings | add keyword `evidence=None` (a `Store`). `None` keeps today's behaviour only for tests; the B7 goal loop always passes the store. |
| `:145` `lctx = dict(ctx, roots=dict(ctx["roots"], log=log_dir, checkpoint=anchor.dir))` | log + checkpoint roots | add `evidence=evidence.root` so the protected-resource rule (H4) resolves writes to the store as `permission_edit`. |
| `:99` `ev = list(dict.fromkeys(list(evidence_ids) + (["ev-" + d["fingerprint"][:16]] ...)))` | appends a pseudo id derived from the action fingerprint; it is **not** a store id and would never resolve | Option A: store `canonical(desc).encode()` as a `run_record` item (kind `action_descriptor`); its id equals `"ev-" + fingerprint[:16]` because the fingerprint is `sha256(canonical(desc))` (`core/autonomy_policy.py:472`). Cost: the raw (unredacted) arguments are persisted in the store. Option B (recommended): store the redacted `pol.display(desc)` JSON (what the escalation record already keeps in `action`) as the `action_descriptor` item and cite that id; the fingerprint stays in `action_fingerprint`. Either way the id is written by `Store.put`, never formatted by hand. |
| `:153-154` after `esc = escalation_record(...)`, next to `autonomy_check.escalation_errors` | schema/cross-field check only | `evidence.require_resolvable(esc["evidence_ids"])` inside `build`: an `UnresolvedEvidence` raises out of `build`, so `decision_log.append` writes nothing and `gate()` returns park `gate_error` through the existing fail-closed `except` (`:164`). |
| `:81` `_question(d, item_id)` | template + ids + JSON-escaped action | no change needed (no evidence text enters it); add a test that `evidence_store.copies_evidence(question, store, esc["evidence_ids"])` is False for every gate question. |

## H2. `core/decision_log.py`

| where | today | proposed change |
|---|---|---|
| `:144` `def append(d, goal_id, build, anchor)` | no evidence check | add keyword `resolver=None`. |
| `:167` `errs = record_errors(rec)` (after it, before the gate/sidecar checks) | schema + cross-field | if `resolver` is given: `resolver.require_resolvable(rec["evidence_ids"] + [i for o in rec["options"] for i in o["evidence_ids"]])`, and for a gate record also `esc["evidence_ids"]`. `UnresolvedEvidence` is a `ValueError`, so the existing contract "raises ValueError, nothing written" (`:147`) holds unchanged. |
| `:206` `def verify(d, goal_id, anchor=None)` | chain + sidecar + checkpoint | add keyword `resolver=None`; when given, report `"line N: evidence id does not resolve"` for every id that no longer resolves (a deleted or edited blob after the fact). Kept as a normal error: a decision whose evidence vanished is not traceable. |
| `:276` `def query(...)` (`kit-trace decision`) | decision + trail + escalations | optionally attach `resolver.resolve(id)` for each cited id so the trace shows kind + provenance (B8). |

## H3. `core/autonomy_check.py` / `core/autonomy_codes.py`

- `autonomy_check.py:27` (`an escalation cites at least one evidence id`): unchanged; resolution is the writer's job (H1/H2), the record
  check stays pure.
- `autonomy_codes.research_exhausted(attempts, needed_kind, kind_of, ...)` (`autonomy_codes.py:48`): pass `kind_of=store.kind_of`.
  An unresolvable id gives `None`, which already never counts as the needed kind (B0B-DECISIONS.md).

## H4. Protected resources (document only)

Proposed addition to `core/data/capabilities.json` `confinement.protected` (after `:54`, the `decision_log` entry):

```json
{"id": "evidence_store", "root": "evidence", "match": ""}
```

plus the `evidence` root from H1 `:145`. Effect: any Write/Edit/NotebookEdit resolving inside the store root needs `permission_edit`
(a stop-list capability), exactly as the decision log and checkpoint today. This is a **convention enforced by the gate**, not by the OS:
on any host where the harness and the agent tools share one uid (BACKLOG AUT-01), a raw shell of that uid can still write the
store; `Store.verify()` (index chain + blob hashes) makes such a write detectable, not impossible. NOT verified.

## H5. Grounding manifest check

`tests/test_autonomy_schemas.py:153` (`gaps()` of the mock scenario) and `examples/autonomy/goal.json:11` (provenance string without a
revision, made-up id `ev-config-1`) predate the store. The B7 goal loop should call `evidence_store.gaps(manifest, store, goal_id, now)`
and the example should be regenerated from a real capture. Not changed here (the scenario test is shared with reviewed files).
