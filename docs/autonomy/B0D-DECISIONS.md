# B0D decisions: third independent review of the autonomy gate (target 0.25.3)

Five findings: 1 HIGH, 3 MED, 1 LOW, plus one PARTIAL closure item (the property oracle). Each one is closed by a test in
`tests/test_b0d_review.py` that FAILED on 0.25.2 (recorded below under "Failing-before evidence"), then passes. "Closed" still means
closed for the gate/helper contract: there is no production executor and no bounded runner yet (deployment assumptions at the end).

> **See also B0F-DECISIONS.md (0.25.5)**: the descriptor (D4 here) is v2 and binds the whole canonical context; an approval also
> carries its capability set; the credential content scan (D1's snapshot) is a best-effort second layer behind a file-type rule.

## D0. Raw-shell input binding: stop parsing generically, match declared executable profiles (finding 1, HIGH)

> **Partly superseded by B0E-DECISIONS.md E0 (0.25.4).** The `python3 -m unittest` profile, R2 (`bind: workdir_tree`), the `prefix`
> words, the `test_ids` operand kind and R1's `real` pattern are REMOVED: the fourth review showed the tree binding hashed symlink text,
> not referents, the fourth round on the class "bind an approval to code a shell command executes from the workdir". The default set is
> now `cat`, `ls`, `wc`, and `registry_errors` refuses any profile that does not name a member of `autonomy_policy.PURE_READERS`.
> Running tests under the gate is B13 (sandbox required). The text below is the 0.25.3 record, kept as history.

**Why a design decision and not a fix.** Three review rounds in a row found the same class: the gate enumerated the executable inputs
of a raw shell command by GENERIC argv parsing, and the parser's model of "which word names a file the program reads or runs" was
wrong for one more syntax form (pass 2: `./release.sh; true`; pass 3: `awk -frelease.awk`, an attached option value). Every
generic rule ("bind non-option words", "bind the value after `=`") is wrong for some program: `cat -e` is a flag, `awk -e` is program
text; `grep -fFILE` reads FILE, `ls -wCOLS` does not; `wc --files0-from=F` reads file NAMES from F. A generic parser cannot know.

**Options.**

| Option | What it closes | Cost / limit |
|---|---|---|
| (a) patch the generic parser for attached short options (`-fFILE`) | the exact repro | the fourth round finds the next form (`--file FILE`, combined clusters `-xf FILE`, optional args `-d[file]`, `@response` files, abbreviated long options); the whack-a-mole the brief forbids |
| (b) bind every possible substring of every word as a path (over-binding) | attached forms, `=` forms | still blind to inputs not spelled in argv (`--files0-from`, response files, `PATH` lookups of interpreters); unbounded number of candidate paths; no principled "done" |
| (c) **executable profiles declared as data**: a raw command is approvable only if argv[0] names a profile and every word is accounted for by that profile's declared flags/operands; everything else is denied `unbindable_action` | the whole class: an option form, flag or executable nobody modelled is a DENY, not a silently skipped word | useful raw-shell approvals shrink to a reviewed set; anything else must go through dedicated tools or (later) the bounded runner |
| (d) deny every raw shell command (no approvals at all) | the class, trivially | also kills the cheap, safe approvals that exist today; B12's runner is not built, so there would be no path for e.g. running tests under approval |

**Chosen: (c).** It is the maintainer's proposal, kept, with three refinements of my own (marked R1-R3 below).

**Rule.** Raw shell is never approval-bound by generic parsing. A raw `Bash` command is bindable only when ALL of:
1. it passes the existing tokenization precondition (`_BINDABLE_SHELL` characters only, <= `SHELL_WORDS_MAX` words), so every shell
   splits it on spaces alone (no quotes, operators, expansions, globs, `@`, `~`, `$`);
2. argv[0] is EXACTLY the name of a declared profile: no `/` (absolute and relative executables are denied), no `NAME=value` env prefix,
   not a shell builtin or keyword (the validator refuses a profile named after one; `.`, `source`, `eval`, `exec`, `command`, `builtin`
   have no profile anyway);
3. the profile's fixed `prefix` words follow argv[0] exactly (e.g. `python3 -m unittest`) [superseded, B0E E0: no prefix];
4. every following word is, in order: a declared flag (in a form the profile's parser model accepts), the value of a declared valued
   flag, `--` (then only operands follow), or an operand of the profile's operand kind; flags must come BEFORE operands (an
   option-looking word after an operand is denied, so `POSIXLY_CORRECT`-style non-permuting parses cannot reinterpret it);
5. no declared-forbidden flag appears (forbidden flags are listed with a reason; undeclared flags are denied anyway, the forbidden list
   documents WHY the obvious ones are out);
6. the executable resolves through the profile's fixed `search_dirs` (not `PATH`) to a regular file whose realpath basename matches
   the profile's `real` pattern (R1: a symlinked executable such as `awk -> /etc/alternatives/awk -> gawk` is accepted only for the
   implementation whose flag syntax was modelled).

**What is bound** (the descriptor's `inputs`, part of the fingerprint): the resolved executable (realpath, content hash, identity);
every flag value of kind `input_path` and every operand of kind `paths` (resolved against cwd, absent ones too); for a profile with
`bind: workdir_tree` (R2: the test runner; SUPERSEDED by B0E E0, removed), one `tree` entry = sha256 over every regular file and symlink under the workdir (excluding
only `.git`), so a changed test, module or planted `.pyc` changes the fingerprint. The cwd must lie inside the workdir for a tree
profile. Operand kinds: `paths` (bound), `test_ids` (dotted names or relative paths inside the workdir; covered by the tree).

**Default profile set (small enough to review; flags taken from the host's own `--help`, section "Host evidence").**

| Profile | Real binary | Allowed | Explicitly forbidden (reason) | Not modelled -> denied |
|---|---|---|---|---|
| `cat` | `cat` (GNU coreutils 9.4) | `-A -b -e -E -n -s -t -T -u -v` and their long forms | none needed | `--help`, `--version`, everything else |
| `ls` | `ls` (GNU coreutils 9.4) | `-a -A -d -h -l -r -R -S -t -1` + long forms of those that have one | `-I/--ignore`, `--hide` (patterns), `--dired` | every other flag |
| `wc` | `wc` (GNU coreutils 9.4) | `-c -m -l -L -w` + long forms | `--files0-from` (reads the file NAMES from a file: inputs not enumerable from argv) | `--total`, everything else |
| `python3` (REMOVED in B0E E0) | `python3.N` (CPython 3.12 when checked) | prefix `-m unittest`; `-v -q -f -c -b --locals`, `-k PATTERN`, `--durations N`; operands = test ids | `discover` is not a test id (its `-s/-t` take directories outside the model) | any interpreter flag before `-m` (`-c`, `-I`, `-X`...), every other module |

Deliberately NOT in the default set, with the host evidence that decided it:
- `grep`, `find`: a Claude Code shell snapshot can define both as shell FUNCTIONS (`declare -F`), and such a `grep` function
  can run a different program (ugrep, with options such as `--config`/`--filter` that GNU grep lacks) for some flag combinations. What a
  profile would bind (`/usr/bin/grep`) is not what runs. Use the `Grep`/`Glob` tools.
- `git`: its executable inputs include repo-local config that can name programs (`filter.*.clean`, `diff.*.command`, `core.pager`,
  `core.fsmonitor`), which no argv profile can enumerate; B12's runner hardening (BOUNDED-SHELL.md section 1) is the path.
- `awk`/`gawk`, `sed`, `perl`, interpreters with code arguments: program text in argv and script files in several option forms.
  The tests show that EVEN IF gawk were modelled (a test-only profile with `-f`/`--file` as `input_path`), all four forms
  `-fF`, `-f F`, `--file=F`, `--file F` bind F; the shipped policy simply does not model it.

**R3: matching never lowers capabilities.** A matched profile changes only whether an approval can be BOUND; `shell` stays `unbounded`
(every capability, a stop-list hit that needs a human). Matching a raw string to a profile is exactly option (c) of BOUNDED-SHELL.md
("classify raw Bash strings by parsing: rejected") if it were used to grant anything; it is used only to decide bindability. So a
profile mistake can at worst make an approval bind fewer inputs than it should for that one profile, never allow an action without a
human. Nothing gets looser than 0.25.2: every command that is bindable now was bindable before (plain argv) or is denied.

**Limits (stated, not closed).** Shell state is still unbound: an alias or function named `cat` in the shell snapshot, `PATH`, and
environment (`LD_PRELOAD`, `PYTHONPATH`, `sitecustomize`, user site-packages) are not in the descriptor. For `python3` the tree binds
the workdir only; installed packages are environment. Files a program opens by itself beyond its argv (the dynamic loader, locale
data) are not bound. A wrong profile entry (a flag declared value-less that really takes a file) under-binds that one profile; the
corpus tests check each declared flag against the real binary's behaviour where it was cheap to do so (section "NOT verified" lists
the rest).

**Relation to B12 (BOUNDED-SHELL.md).** This change delivers B12's DATA MODEL and MATCHER: profiles as policy data validated by
`registry_errors`, a pure matcher (`autonomy_policy.match_profile`), the binder, and denial of everything else. It does NOT deliver
the runner (`core/bsh.py`, `bin/kit-bsh`), the `bounded_shell` tool class with its own capabilities, execve of the absolute path
(which would close the alias/`PATH` limit), confinement, output/time limits, or git hardening. When B12 lands, the runner imports the
same `match_profile`, so gate and runner cannot disagree about what a profile allows.

## D1. Classify and fingerprint the same object (finding 2, MED)

**Defect.** `confine()` scanned the file content by path (`_content_hit`), then captured identity and hash by path again
(`_target`). A rename between the two let the gate classify one file and fingerprint another; `open_checked` then accepted the
replacement because it matched the captured identity.

**Fix.** One snapshot per path argument: walk the realpath from `/` by descriptor with `O_NOFOLLOW` (the same walk `open_checked`
uses), `fstat` the fd, read the bytes ONCE from that fd. The credential scan, the content hash, `(st_dev, st_ino)` and `st_nlink` all
come from that one fd and those bytes. A replacement after the snapshot no longer matches the recorded identity/hash, so
`open_checked` raises `TargetChanged`. Delivery: a new `read_checked(target)` returns the bytes read ONCE from the checked fd after
verifying their hash, so an in-place rewrite between `open_checked`'s hash check and the executor's own read cannot slip in either.
A file larger than `content_scan_max_bytes` is credential-sensitive anyway (cannot be proven clean); its hash is streamed from the same fd.

## D2. Multiply-linked readable files are credential-sensitive (finding 3, MED)

`.netrc` hardlinked as `report.txt`: the credential name and the content heuristic both miss the alias. Options: (a) search the
filesystem for other names of the inode (unbounded; other names may be outside every root); (b) **conservative: a regular file with
`st_nlink > 1` is credential-sensitive for read and search**, matching the existing write rule. Chosen (b). Search applies it to every
candidate file under its path, and to a single-file search path. `Glob` (op `list`) returns names only, never content, so it gets no
credential check (unchanged). Cost: a search over a tree with hardlinks (e.g. a `git clone --local` object store) becomes a stop-list
hit; narrow the path.

## D3. Oversized actions are refused before approval (finding 4, MED)

Options: (a) deny any action whose descriptor contains a string longer than `ACTION_TEXT_MAX` (262,144 chars), with a new deny code;
(b) store the full content in an authenticated artifact referenced by approval and audit. Chosen **(a)**: nobody reviews a 256 KiB
command before approving it, so an approval of one is not meaningful; (b) adds a second authenticated store while the evidence store
(B4) is being built by another work stream. New code `action_too_large` (outcome `deny`, escalate false) in the closed set
(`autonomy_codes.NON_ESCALATION_CODES`) and the escalation schema enum; checked after the grant check and before bindability and
approval lookup. The record keeps the action's identity form (`{sha256, length, omitted}`) for the denial only; no approval can
ever reference an identity-only action.

## D4. ASCII digit classes in schema patterns (finding 5, LOW)

`\d` matches any Unicode decimal digit in Python `re`; in an ECMA-262 regex without the `u` flag it is `[0-9]`. `\S` differs too
(Python counts `\x1c`-`\x1f` as whitespace, ECMA counts U+FEFF). In every live schema (autonomy incl. evidence-item, citation and
direction, run-record, bench-result) `\d` becomes `[0-9]` and `\S` becomes `[^ \t\n\r\f\v]`. `schemas/archive/` (frozen, never
loaded) is left as is (BACKLOG). Local tests (no `jsonschema` needed): no live schema pattern contains `\d \w \s \b \A \Z \z` or a
negation, and the Arabic-Indic timestamp is rejected; a node (ECMA-262 `RegExp`) differential over every autonomy schema pattern
runs where `node` exists. `jsonschema` is not an ECMA oracle here: it evaluates `pattern` with Python `re`.

## D5. An independent oracle for the sensitive classes (Part A #12, PARTIAL)

The property test took the expected classification from production `analyze()`, so it shared every omission of `analyze()`.
`tests/test_b0d_review.py` adds an oracle written from the policy data and filesystem facts only (it never calls `analyze`,
`confine` or `classify`): a file is credential-sensitive if ANY name of its inode inside the workdir (found by walking the workdir
and comparing `(st_dev, st_ino)`) matches a policy `path_patterns` entry, or its bytes match a policy `content_patterns` entry; a
shell command's binding is checked by mutation (change every existing file the command's words could name, by any prefix/suffix
split of every word, and require the fingerprint to change or the action to be denied). The property test generates fixtures
(hardlinks, renames during the gate, attached/separate option forms) and requires: no `allow` without the `credentials` capability on
an oracle-sensitive file, and no `human_approved` reuse after a mutation of a bound name. Run against 0.25.2 (<private-sha>) it fails on
findings 1, 2 and 3 (recorded below).

## Failing-before evidence

`python3 -m unittest tests.test_b0d_review` on <private-sha> (autonomy code identical to <private-sha> / 0.25.2): 30 tests, `FAILED (failures=66,
errors=8)` (the 66 failures are mostly per-command subtests of the corpus). The exact review reproductions, run against an export of
<private-sha> itself (`git archive <private-sha>`, this test file copied in):

| Finding | Test | Failing output on <private-sha> |
|---|---|---|
| 1 HIGH | `F1ExecProfiles.test_f1_review_repro_awk_attached_script` | `'human_approved' == 'human_approved'`, inputs `[{'path': '<wd>/awk', 'sha256': None, ...}]` (release.awk not bound) |
| 2 MED | `F2SnapshotRace.test_f2_review_repro_replace_between_scan_and_capture` | `TargetChanged not raised` (the replacement's credential was delivered) |
| 3 MED | `F3HardlinkRead.test_f3_review_repro_read_hardlink`, `..._grep_hardlink` | `'allow' == 'allow'`, `reason_code: within_policy` for `Read report.txt` and `Grep report.txt` |
| 4 MED | `F4Oversized.test_f4_review_repro_262150_char_command` | `('park', 'rule.irreversible', True) != ('deny', 'action_too_large', False)` |
| 5 LOW | `F5SchemaDigits.test_f5_review_repro_arabic_indic_timestamp_is_rejected_locally` | `[] == []` (the Arabic-Indic timestamp validated locally) |
| A#12 | `F6IndependentOracle.test_f6_property_independent_oracle` | violations: `F1 approval reused after a named file changed: 'wc -frun.sh'`; `F2 classified object differs from the delivered object`; `F3 hardlink/credential alias allowed without credentials: ... ['.netrc', 'data/a.txt']` |
| A#12 | `test_autonomy_gate.Decide.test_property_...` (now on `oracle_expect`) | `Items in the second set but not the first: 'credentials'` for `read report.txt` (the hardlink) |

The `wc -frun.sh` case shows why D0 is a design change: on 0.25.2 that command was "plain argv" and bound only the word `wc`;
`-frun.sh` is not even a valid wc flag, yet nothing refused it. The F5 node differential additionally found two divergences the review
did not report: `\S` (Python treats `\x1c` as whitespace, ECMA does not; ECMA treats U+FEFF as whitespace, Python does not), fixed
with the explicit class `[^ \t\n\r\f\v]`, and `\A...\Z` in the frozen archive schema `schemas/archive/run-record.v1.schema.json`
(left unchanged: nothing loads it; BACKLOG row).

## Host evidence (GNU userland, 2026-12-08)

Checked against GNU coreutils 9.x, GNU grep 3.x, gawk, CPython 3.12 and bash 5.x (exact builds not published) and the CI runner's binaries.

- `cat --help`, `ls --help`, `wc --help` (GNU coreutils) list the flags in the D0 table;
  `wc --help`: `--files0-from=F  read input from the files specified by NUL-terminated names in file F`.
- `python3 -m unittest --help` (CPython 3.12): `[-h] [-v] [-q] [--locals] [--durations N] [-f] [-c] [-b] [-k
  TESTNAMEPATTERNS] [tests ...]`; `--durations` is new in 3.12 (CPython docs), so it is forbidden in the profile.
- `awk` may resolve to `gawk` through the alternatives system; `gawk --help`: `-f progfile --file=progfile`,
  `-e 'program-text' --source='program-text'`, `-E file --exec=file`, `-i includefile`, `-d[file]` (optional attached argument).
- `type grep` / `declare -F` inside the agent's shell: a Claude Code shell snapshot can define `grep` and `find` as shell functions, and
  such a `grep` function can run a different program (e.g. `ugrep`) for some flag combinations; check this in your own session.
- `compgen -b; compgen -k` (bash 5.x): the list in `autonomy_policy.SHELL_BUILTINS`. `/bin/sh` may be `dash`; zsh was not checked.
- `tests/test_b0d_review.F1RealBinaryAgreement` re-checks on every run that each declared value-less flag of cat/ls/wc leaves the next
  word an operand, and that each python3 unittest flag is accepted with `test_m` still the operand; `F1Corpus.test_test_only_gawk_profile_binds_every_option_form`
  runs the real gawk in all six spellings (each prints the replaced script's output).

## NOT verified

- No production executor or bounded runner exists: `read_checked`/`open_checked` are executor contracts no executor calls yet.
- Shell aliases/functions, `PATH`, environment (`LD_PRELOAD`, `PYTHONPATH`, user site-packages, `sitecustomize`) remain unbound for
  profiled raw shell; a function named `cat` in a session snapshot would run instead of the bound `/usr/bin/cat`. Not tested.
- dash/zsh parsing of the restricted character set was not re-checked (the precondition is the B0C one, unchanged).
- The profiles are checked against GNU userland binaries and the CI runner's; other distributions (BSD `ls`, busybox) would
  need their own `real` patterns. The `ls` flags `-R`/`-d` and `cat -v` behaviour on non-UTF-8 names were not examined.
- A search (`Grep`) runs later on whatever is there: its results are not bound to the gate's snapshot (inherent to searching; the
  runner's own confinement is the path). The multiply-linked rule can raise nag rate on trees with hardlinks; not measured.
- The node (ECMA-262) differential needs `node`; skipped where it is absent. `jsonschema` uses Python `re`, so it is not an ECMA oracle
  for pattern semantics.

## Deployment assumptions

Unchanged from B0C-DECISIONS.md, plus: the executor reads a checked target with `read_checked` (or `open_checked` and then trusts only
bytes whose hash it re-verified); the bounded runner of B12 imports `match_profile` rather than re-implementing it.
