# Independent review history (rounds 1-8)

> Provenance: the rounds below ran against the project's private history; `<private-sha>` marks a commit of that history,
> not reproducible here.

Every round was a review by a model of another vendor than the author (an external cross-vendor reviewer), run against the version named, and every round before
#8 ended `DO-NOT-FREEZE`. The 1.0 freeze condition (docs/STABILITY.md): an independent review that returns **no HIGH and no unfixed-by-design
MEDIUM in the guaranteed scope** (`claude-code` adapter + neutral core). Severity splits were only recorded in the repo for rounds 7 and 8;
for rounds 1-6 the CHANGELOG records finding IDs, not severities, so those cells say so rather than guess.

| round | reviewed | findings (IDs, per CHANGELOG / review table) | HIGH | MEDIUM | verdict | fixed in |
|---|---|---|---|---|---|---|
| 1 | 0.12.0 | "all findings of the independent freeze review" (CHANGELOG 0.13.0 lists the fixes; no ID scheme) | not recorded | not recorded | DO-NOT-FREEZE | 0.13.0 |
| 2 | 0.15.0 | F4, N1, N2, A1, ABI 1-2 and further items (CHANGELOG 0.16.0) | not recorded | not recorded | DO-NOT-FREEZE | 0.16.0 |
| 3 | 0.16.0 | F14, F15-6, A1b, ABI3, ABI4a, N1, N2 and more (CHANGELOG 0.17.0) | not recorded | not recorded | DO-NOT-FREEZE | 0.17.0 |
| 4 | 0.17.0 | M1-M15, ABI-5 (16 IDs) | not recorded | not recorded | DO-NOT-FREEZE | 0.18.0 |
| 5 | 0.18.0 | A1-A4 plus M9/M10/M15/ABI3/N3 residuals (9 IDs) | not recorded | not recorded | DO-NOT-FREEZE | 0.19.0 |
| 6 | 0.19.0 | B01-B09, ABI1-ABI6 (15 IDs) | not recorded | not recorded | DO-NOT-FREEZE | 0.20.0 |
| 7 | 0.20.0 | R01-R15, D01 (16 IDs) | 4 | 11 | DO-NOT-FREEZE | 0.21.0 |
| 8 | 0.21.0 | F01-F17, D01, G01-G04, X01-X02 (24 findings) | 2 (F01, F02) | 19 in scope (F03-F17 = 15, G01-G04 = 4) + 2 excluded-scope (X01, X02) | DO-NOT-FREEZE | 0.22.0 fixes the 2 HIGH and a MEDIUM subset (see below) |

Round 7 also had 1 LOW (D01 doc) counted in the 16 IDs; round 8 has 1 LOW (D01, fixed in 0.22.0) and 3 CHECK/UNVERIFIED notes (V01-V03, U01).

## Round 8 disposition (0.22.0)
* **Fixed in 0.22.0 (2 HIGH + 9 MEDIUM + D01):** F01, F02, F05, F06, F07, F08, F10, F12, F15, F16, D01 (CHANGELOG 0.22.0, `tests/test_kitp22.py`).
* **Left open by 0.22.0, closed by 0.23.0 (docs/OPEN-FINDINGS.md, `tests/test_kitp23.py`; closed by this repo's own tests, NOT re-reviewed independently):** F03, F04, F09, F11, F13, F14, F17 (7 fixable MEDIUM defects), G01-G04 (4 guard-coverage gaps), and X01, X02 (excluded scope).
* **Consequence:** the freeze condition is NOT met: no independent review of 0.23.0 exists. A round-9 reviewer should re-run round 8's reproductions (they are now regression tests) and attack the new surfaces (audit type-totality, `outcome_reason`/`unattributed_tokens`, the generated fuzz/CLI cells).
