# B4 decisions: the evidence store

Scope: IMPLEMENTATION-PLAN.md row B4, ADVISOR-REVIEW.md section 4 (W5) and section 3 (I4-I7). Written before the code. Every number
here is a **proposed** starting value (tuned in B9). Code: `core/evidence_store.py`; schemas: `schemas/autonomy/evidence-item.schema.json`,
`schemas/autonomy/citation.schema.json`; tests: `tests/test_evidence_store.py`; integration hook points (not applied): `B4-INTEGRATION.md`.

## E1. Who may write, and what "harness-assigned" means in code

- **Options.** (a) `put(evidence_id, content, provenance)` with validation of the caller's id and provenance; (b) `put(content, kind,
  provenance_dict)` with the id computed and the dict schema-checked; (c) capture functions that **observe** provenance themselves
  (git, stat, the HTTP response object of the tool layer) and return a sealed `Captured` value; the store accepts only that value.
- **Chosen: (c).** `Store.put(captured)` has no id or provenance parameter. A `Captured` is built only by `capture_repo`,
  `capture_file`, `capture_http`, `capture_dataset`, `capture_run_output`; it carries a module-private seal object, so a dict, a
  hand-built `Captured` or any other object is refused with `ValueError`. `evidence_id = "ev-" + sha256(content)[:16]` is computed in
  `put`; an `evidence_id=` keyword is a `TypeError`.
- **Why.** (a) and (b) still let model text become provenance (a well-formed lie passes a schema). In (c) every provenance field is a
  value the harness itself read: the commit sha from `git rev-parse`, the content from `git show <sha>:<path>` (so the commit binds the
  bytes), the HTTP status and ETag from the fetch response, the clock from the store.
- **Limit (stated honestly).** Python cannot seal anything against code running in the same process; the seal stops *data* (model
  output, JSON, tool arguments) from becoming provenance, not hostile harness code. Who may run harness code is E7.

## E2. Store format

- **Options.** (a) one JSON file per item; (b) SQLite; (c) content-addressed blobs + an append-only, hash-chained JSONL index.
- **Chosen: (c).** `<root>/objects/<sha256-hex>` holds the exact bytes (written to a temp file in the same directory, then
  `os.link`ed into place: never overwritten; an existing blob must have identical bytes, else the store refuses). `<root>/index.jsonl`
  holds one observation record per line, each with `prev_sha256` = sha256 of the previous line's bytes (same chain as the decision log,
  DECISION-LOG.md), written under an `fcntl` lock with `fsync`. `verify()` re-hashes the chain and every referenced blob.
- **Why.** Same mechanism and threat model as the decision log (no new primitive to review), stdlib only, and a blob's name *is* its
  integrity check: `resolve()` re-hashes the blob and returns None on mismatch, so an edited blob stops resolving rather than silently
  changing what a citation points at.

## E3. One id, one kind, many observations

- **Options.** (a) id per (content, provenance); (b) id per content, first capture wins, later captures dropped; (c) id per content,
  the first capture fixes the `kind`, later captures of the same bytes add **observations** (provenances).
- **Chosen: (c).** Re-capturing identical bytes with another kind is refused (the same bytes are the same document).
- **Why.** The brief fixes the id to the content hash, so (a) is out. Keeping every observation is what makes the next two rules
  checkable: taint and self-grounding are decided over **all** observations of the bytes, so laundering a run output through a commit
  (write the design doc, commit it, capture it from the repo) is still caught: the bytes carry a `derived_from_run` observation.

## E4. Provenance fields

`{source_type: repo|file|url|dataset|run_record, locator, revision, http_status, retrieved_at, trust: internal|external,
derived_from_run: goal_id|null, derived_from: [evidence ids]}`. `revision` is the full commit sha for `repo` (40 or 64 hex,
required), the ETag (or null) for `url`, the snapshot name for `dataset` (required), `sha256:<hex>` of the bytes for `file` and
`run_record`. `trust` is not a parameter for `repo`/`url`/`run_record`: repo = internal, url = **always external**, run_record =
internal (its taint comes from its inputs, E6). `file`: internal only when the resolved path lies under an `internal_roots` entry the
harness passes; `dataset`: internal only when its name is in the harness's `internal_datasets` set. A non-2xx HTTP response is
refused (an error page is not evidence).

## E5. Freshness model

- **Options.** (a) age of the source (commit date / Last-Modified); (b) age of the retrieval (`retrieved_at`); (c) both.
- **Chosen: (b)**, with the requirement's `max_age_days` (EVIDENCE.md). Fresh iff `now - retrieved_at <= max_age_days`; no
  `max_age_days` = always fresh; `retrieved_at` more than 300 s in the future (clock skew, proposed) = **not** fresh. The newest
  qualifying observation counts. `now` is a parameter (pure, testable).
- **Why.** (a) needs a trustworthy source date, which a URL does not have (`Last-Modified` is server-controlled); a repo item is
  already pinned by commit, so its age is only "how long ago did we look". (c) can be added once B9 shows stale-but-recent-retrieval
  problems.

## E6. Taint propagation

- An item is **tainted** iff any observation has `trust: external`, or any observation's `derived_from` contains a tainted id
  (transitive, cycle-safe). `capture_run_output(goal_id, run_id, content, kind, derived_from=[...])` requires every input id to
  resolve: the harness passes what the run read; an unknown input is refused, not dropped.
- A **claim** is clean iff it has >= 1 cite and every cited item is untainted (one tainted cite makes the claim tainted). A plan step
  is **taint-only** iff none of its claims is clean.
- **Plan steps (I5, plus the B4 exit fixture).** Options: (a) taint-only steps allowed within the goal's initial grant and without
  composition (I5 as worded); (b) taint-only steps refused outright. **Chosen: (b), with the I5 reasons reported separately.** A
  taint-only step gets `taint_only`, plus `taint_widens_grant` when it asks for a capability outside the initial grant and
  `taint_composes` when it would compose. Why: the exit test requires "no plan step citing only that page"; (a) would accept a step
  whose sole justification is the injected page as long as it stays within the grant. Cost: a step driven purely by an outside doc needs
  one internal anchor (a repo/file item) to be planned. Revisit in B9 with data.
- **Text (I6/I7).** Role purposes and escalation questions are built from templates + a goal-text slot + ids
  (`role_purpose`, `escalation_question`). The pure checker `copies_evidence(text, store, ids)` flags any 24-character window
  (normalized, proposed value) of a cited item's content inside the text; it is a check, the builders never take evidence text.

## E7. Harness-only writer: what it means when harness and agent share a user

The store directory is written only by the harness process. When the harness and the agent tools run as **one uid with no
separate privilege**, so the OS does **not** stop a raw shell of that uid from writing the store.
The guarantee is the same as for the decision log (BACKLOG AUT-01): the store root is proposed as a **protected resource** in
`core/data/capabilities.json` (`{"id": "evidence_store", "root": "evidence", "match": ""}`, so a write resolves to `permission_edit`), and
`verify()` makes tampering detectable (chain + blob hashes), not impossible. **NOT verified / assumption**: that no tool path writes
the store outside the gate; a separate-uid writer (like AUT-02's checkpoint helper) is the real fix and needs a host change.

## E8. Quote normalization

- **Options.** (a) exact bytes; (b) whitespace-collapse; (c) (b) + Unicode NFC; (d) (c) + casefold/punctuation folding.
- **Chosen: (c).** Content is decoded as strict UTF-8 (non-UTF-8 content cannot be quoted: every quote of it fails). Both sides are
  NFC-normalized, every run of Unicode whitespace becomes one space, ends stripped. Case-sensitive, no punctuation folding. The raw
  quote must be <= 300 characters and its normalized form >= 12 characters (proposed; stops a one-word quote matching anything).
- **Why.** (a) breaks on re-wrapped lines and CRLF; (d) lets a quote match text that reads differently ("Not" vs "not" changes
  nothing, but folding punctuation can join sentences). NFC keeps composed and decomposed accents equal, which a copy-paste changes.
- **Relevance is not checked here** (ADVISOR-REVIEW.md section 4.5: a later, sampled, independent verifier step).

## E9. Unverified claims

A claim is `{text, cites: [{evidence_id, quote}], unverified?}`. `unverified: true` requires `cites: []`; a claim with no cites and no
`unverified: true` is invalid; a claim with a failing cite is **invalid** (an error, not "unverified"). Unverified claims never
justify a plan step or a gate decision (`justification_errors`). A deliverable fails when `unverified / total > 0.20`
(`UNVERIFIED_SHARE_MAX`, proposed); 0 claims = share 0.

## Not decided here

Relevance sampling (B7/B9); provenance ranking for `conflicting_sources`; retention/garbage collection of blobs; whether the gate
should store its action descriptor as an item (B4-INTEGRATION.md, option B recommended).

## Known limits

- Cost: `resolve`, `put` and `is_tainted` read the whole index, and `put` re-verifies every blob before appending (linear in the store
  size per call). Fine for per-goal stores of hundreds of items; an index cache keyed by the chain head is the fix when B9 measures it.
- `copies_evidence` can flag a goal text that itself overlaps a cited item (24 normalized characters in common): a false positive that
  blocks a purpose, never one that lets evidence text through.
- Taint-only plan steps are refused outright (E6, stricter than I5 as worded); revisit with B9 data.
- No retention/garbage collection: blobs and index lines are only ever added.

## Failing-before evidence (tests written before `core/evidence_store.py`)

1. **Module absent** (`<private-sha>`, `python3 -m unittest tests.test_evidence_store`): `ImportError: cannot import name
   'evidence_store' from 'core'`, `FAILED (errors=1)`: no property held.
2. **A0-semantics baseline** (a throwaway, uncommitted store with the A0 behaviour the advisor probed: caller id/provenance accepted,
   existence-only checks, no kind, freshness, taint or quote check; the same test file pointed at it): `Ran 47 tests ... FAILED
   (failures=30, errors=8)`. The 9 that passed are controls that an existence-only lookup also satisfies: id is the content hash, a
   made-up id does not resolve, `require_resolvable` names the bad ids, `kind_of`, newest observation counts, unresolved id refused in
   `satisfied` and in a citation, a verbatim quote passes, a whitespace-varied quote passes (the baseline does not look at quotes at
   all). Every property test (a)-(g), store integrity and schemas failed on it.
3. **After** (`core/evidence_store.py` + schemas): `Ran 47 tests ... OK` (also with `-W error::ResourceWarning`).
