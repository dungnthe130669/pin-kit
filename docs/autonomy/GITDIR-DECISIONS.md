# GITDIR decisions: typed writes and resolved git control paths

Status: beta. Scope: one finding, reproduced at the decision layer on `<private-sha>` (0.25.14) by two sessions of the same model
family (the git-dir probe) and raised in cross-vendor review R14 (item R14-1, B13 design). The fix is written and tested by the
same model family (Opus). That is weaker evidence than a review by another vendor; nothing here is vendor-independent, and the kit makes no
stability claim. The design was set by the owner (items 1-5 below); this document records the options, the choice, the limits and what
was NOT verified.

## The finding

Typed writes (`Write`/`Edit`/`NotebookEdit`, tool class `write`, confine op `write`) were classified by NAME: the protected entry
`workdir_policy` in `core/data/capabilities.json` matches `(^|/)\.git(/|$)` and `(^|/)\.<x>/hooks(/|$)` on the lexical path and on the
realpath, exact and NFKC+casefolded (`autonomy_policy._protected`, called from `confine()`). Nothing read a `.git` FILE's `gitdir:`
pointer, a `commondir` file or `core.hooksPath`, and nothing recognised a git directory by its content. So these writes were
`allow within_policy` with grants `{write_workdir}`:

- `<name>/config`, `<name>/hooks/*` of a gitdir under any other name (`git init --separate-git-dir wd/metadata`), a symlink alias of
  it, the store behind a `.git` pointer file (`gitdir: ../store3`), a `commondir` file;
- the effective `core.hooksPath` directory (`tools/githooks`, `.githooks`, `.husky`).

A plain `git status` by a human then runs `core.fsmonitor`, and the next commit runs a hook, outside any sandbox. MEDIUM today (no executor
is wired, BACKLOG AUT-11), HIGH once a typed-write executor is wired.

## Decisions

### 1. One shared resolver (owner decision 1)

- **Options.** (a) More registry regexes (names of common hook dirs, `metadata/`): cannot follow a pointer or read config, and stays a
  guess at names. (b) Make `confine()` read git state inline: the B13 runner would need a second copy. (c) **A separate pure module
  `core/gitdir.py`, called by `confine()` for op `write` and, later, by the B13 runner (S1b).**
- **Chosen: (c).** `gitdir.control_reason(paths, check)` takes absolute paths (confine passes both the lexical form and the realpath of
  the target, as `_protected` does) and the caller's budget callback, and returns a reason string or None. Any reason adds
  `permission_edit` (the registry's `protected_capability`), so the write escalates and a HUMAN applies it. The resolver can only add
  protection; nothing in it can produce an allow.
- **What it resolves**, walking UP from each path, one ancestor at a time, to `/`:
  - `pointer_name`: basename `commondir` or `gitdir` (any case): the files that redirect git.
  - `hook_dir_name`: a component `.githooks` or `.husky` (any case) above the file: hook-manager directories. husky v9 sets
    `core.hooksPath=.husky/_` and its wrappers source `.husky/<hook>`, so the hooks dir alone would miss the scripts that run.
  - `dotgit`: any `.git` component (any case). Duplicates the registry rule on purpose: the runner calls the resolver alone.
  - `gitdir`: the path or an ancestor is a git directory BY CONTENT at any name: a `HEAD` file (or symlink) plus a `config` or
    `commondir` file or an `objects` or `refs` directory. The entry the write would create counts (a write of `x/HEAD` next to an
    existing `x/config` is protected), so a layout cannot be completed by typed writes without a human. **Correction (R1 F1, 0.25.20):**
    until 0.25.19 this held for typed writes only: the created entry was always counted as a FILE, so a bounded-shell `mkdir x/objects`
    next to `x/HEAD` (and a directory `mv -n -T` destination) completed a layout unflagged. Since 0.25.20 the caller passes everything
    the call creates (`created=`, a `mkdir` operand's leaf and ancestors as directories, a `mv` destination with its source's type) and
    every operand is judged against that union (section "R1 fixes"). Covers separate gitdirs, bare
    repositories, `.git/worktrees/*`, submodule `.git/modules/*` and `<gitdir>/modules/*` at any name.
  - for every ancestor `A` holding `.git` (a directory, a symlink to one, or a `gitdir:` pointer file, relative or absolute), the
    repository with worktree top `A`: `repo_gitdir` (inside the resolved gitdir, even without a valid layout), `repo_commondir` (inside
    the resolved `commondir`), `hooks_path` (inside the effective hooks directory: the last `core.hooksPath`, relative to the worktree
    top and to each `core.worktree`, else `<commondir>/hooks`), `config_program` (the file named by the first word of a program-valued
    key that contains a `/`: `core.fsmonitor` when not a boolean, `core.sshCommand`, `core.pager`, `core.editor`, `core.askPass`,
    `sequence.editor`, `diff.*.command`, `diff.*.textconv`, `merge.*.driver`, `filter.*.clean|smudge|process`, `credential.helper`,
    `gpg.program`, `alias.*` starting with `!`). Nested repositories are all checked (inner and outer).
- **Config is read with a parser, never with git.** `gitdir.parse_config` accepts the documented syntax (sections, `[s "sub"]`,
  deprecated `[s.sub]`, comments, quotes, escapes `\\ \" \n \t \b`, line continuation, a UTF-8 BOM) and raises on anything else. No
  subprocess, no exec, no hook. (0.25.15 read no global or system config; since S1c2 they are read, see L3.)
- **Fail closed.** A malformed `.git` pointer file or `commondir`, an unparseable config, a non-UTF-8 file, a file over its cap
  (pointer 4096 bytes, config 1 MiB), a `.git` that is neither a directory nor a regular file, a path deeper than 256 components, or an
  unreadable ancestor raises `GitdirError` (a `ValueError`): `confine()` raises and the gate parks `gate_error`. Config it parses but
  does not fully understand makes EVERY path of that repository's worktree `permission_edit` (`fail_closed:<what>`): `include` or
  `includeIf` (any form), `extensions.worktreeConfig` not definitely false (so `config.worktree` is never needed), an empty
  `core.worktree`, an empty or `~` `core.hooksPath`, a program value whose words cannot be split or that starts with `~`.
- **Bounded work.** One budget check per ancestor (the confine `_Budget`, so `CONFINE_BUDGET_S` covers it), at most 256 components,
  per ancestor a fixed number of `lstat`s plus at most one pointer, one `commondir` and one config read with the caps above.

### 2. `.gitattributes`, `.gitmodules`, `info/attributes` (owner decision 2)

- `.gitattributes` and `.gitmodules` stay **open** (allow with `write_workdir`). A `filter=`/`diff=`/`merge=` attribute only runs a
  program that a config defines, and every config is now protected or makes the repository fail closed. `.gitmodules` `update=!cmd` is
  ignored by modern git for clones (not tested here: NOT verified). Protecting them would escalate ordinary work for little gain.
- `<gitdir>/info/attributes` stays **closed**: it is inside a gitdir (by name for `.git`, by content at any other name).

### 3. TOCTOU (owner decision 3)

The resolver runs at decision time on the filesystem as it is then. A change between the decision and the tool's access (a `.git` file
created, a hooksPath set by another process, a directory swapped for a symlink) is not seen. That is the same after-open race as every
other confine check (BACKLOG AUT-05): closing it needs enforcement at access time, which is the executor contract and the B13 runner's
job (its realpath-of-parent check, design 3.2/3.5). The decision descriptor binds the target's content identity as before; it does not
bind the repository's config.

### 4. The human-approved flow stays (owner decision 4)

`permission_edit` means a HUMAN applies the write. Editing `.githooks/*`, `.husky/*`, the hooks dir or a gitdir file now always goes
through that path; no new auto-allow exists anywhere (the change can only add `permission_edit`; the regression table shows no
widening).

### 5. Everything else byte-identical (owner decision 5)

No registry change (so `policy_revision` is unchanged), no new capability, no schema change. A write outside every git layout and
outside every repository with a hooksPath/program/include setting gets exactly the old capabilities. The one listed exception is the
new tightening (allow -> `permission_edit`, or park on a malformed git file), shown as regression rows c45-c52.

## Limits (stated)

- **L1 hooks dir outside the worktree.** The walk goes UP from the target, so a hooks directory or program file that lies OUTSIDE the
  repository's worktree (`core.hooksPath=../shared`, an absolute dir elsewhere in the workdir) is protected only when it is otherwise
  protected (hook-manager name, gitdir, outside the workdir). Pinned by `test_known_limit_hooks_dir_outside_every_enclosing_worktree`.
  **Narrowed (R1 F2, 0.25.20):** this stays true for a LOCAL relative value (`../shared`); a SYSTEM/GLOBAL absolute (or `~/`) hooks
  dir is known without any walk and is now protected for every path, in or outside a repository (writes into it, mkdir/mv into it,
  renaming it or an ancestor). Until 0.25.19 only renaming it (or an ancestor) was caught; the R1 review showed an agent-written hook in
  such a directory running on a human commit in an unrelated repository.
- **L2 a pointer elsewhere.** A `.git` pointer file in another directory that names a directory without a valid layout is not found
  from that directory. Harmless while the layout is invalid (git refuses it); completing the layout needs a write the `gitdir` rule
  catches: for typed writes since 0.25.15, for bounded-shell `mkdir`/`mv` only since 0.25.20 (R1 F1; before that a `mkdir` could
  complete it). NOT verified: the dangling-pointer variant end to end (a commit in the pointing worktree running `x/hooks/pre-commit`).
  Bash/PowerShell writes are not covered (B13 scope).
- **L3 global and system config (narrowed by S1c2).** Since S1c2 the system and global files are read (see "S1c2" below), with the
  GATE's process environment standing in for the environment of the human who later runs git (same account). A human who runs git with
  other variables (`GIT_CONFIG_GLOBAL`, `HOME`), a git built with another `ETC_GITCONFIG`, `GIT_CONFIG_COUNT`/`GIT_CONFIG_PARAMETERS`
  or `-c` on the command line, and a config changed after the decision are not seen. Human-side defence (outside kit scope):
  `safe.bareRepository=explicit`, no relative global hooksPath. **Narrowed (R1 F3, 0.25.20):** the config FILES the gate's environment
  names (system, XDG, `~/.gitconfig`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`; every symlink hop and the final target; present or not)
  are protected resources (`config_file`) when a write reaches them; until 0.25.19 a dotfiles workdir holding the human's global config
  was agent-writable. Files those configs INCLUDE are out of scope: an `include`/`includeIf` in system/global config still flags every
  repository (fail closed), but the included file itself is not protected outside repositories.
- **L4 program heuristics (replaced by S1c2 G4).** 0.25.15 treated only the first word of a program value as a file. Since S1c2 a
  code-bearing key in the repository's own config flags the whole repository, and a system/global value is resolved word by word (see
  "S1c2"). What stays: a bare command found through a `PATH` that contains a workdir directory is not followed (R-EXEC (b)).
- **L5 false positives.** A directory with a `HEAD` file and a `config` file, or an `objects`/`refs` directory, is a gitdir to the
  resolver even if git would reject it (git also needs a valid HEAD and both `objects` and `refs`). Since 0.25.20 this includes a
  bounded-shell `mkdir objects`/`refs` (or a directory `mv` onto those names) next to a `HEAD` file (R1 F1). A file named `commondir`/`gitdir`, or
  any file under a `.githooks`/`.husky` directory, escalates. Accepted: the cost is a human approval, never an allow.
- **L6 case-insensitive filesystems.** Comparisons fold case and Unicode; the marker `lstat`s use the exact names, which a
  case-insensitive filesystem also resolves. Only Linux (ext4, case-sensitive) was tested.

## Tests (red first)

`tests/test_gitdir.py` (in `make adversarial`): every row of the probe table, plus a hardlink to a gitdir file (already closed by the
nlink > 1 rule, shown), submodule `.git/modules/*` and `<gitdir>/modules/*`, worktreeConfig (true: fail closed; false: understood),
`core.hooksPath` relative and absolute (and outside the workdir), include/includeIf (fail closed), an unparseable config (park), a
malformed pointer (park), a `.git` file pointing outside the workdir, a symlink chain, case and Unicode variants, nested repositories, a
bare repository inside the workdir, look-alikes without `HEAD` (not protected), a write that completes a layout, program-valued keys,
and the known limit L1. Every gate case asserts Write, Edit and NotebookEdit agree. Unit tests of the resolver and the parser; two
real-git oracle classes (skipped without git); a seeded fuzz.

### Fuzz oracle

`Fuzz.test_resolver_and_confine_agree_with_the_spec_oracle`: seed 20261288, 1,000 generated trees, 3 targets each (3,000 decisions).
Each tree is built at random from: full gitdirs, partial layouts (random subsets of HEAD/config/objects/refs, some complete), plain
dirs, worktrees with `.git` pointer files (relative or absolute) whose gitdir config sets a random `core.hooksPath` (`hk`, `tools/hk`,
`../sharedN`) or an `include`, and absolute symlinks to any of them. Targets combine a random base (any dir, symlink or the root) with a
random tail (`config`, `HEAD`, `hooks/pre-commit`, `objects/aa/bb`, `commondir`, `.husky/x`, `head`, ...).

**The oracle** (`_oracle` in the test) is computed from the GENERATOR's record of the tree (which dirs are gitdirs, which marker sets
the partial dirs hold, which worktree points where with which hooksPath or include, where each symlink points), not from the filesystem
and not from `core/gitdir.py`. It states the rule set of decision 1 directly. Two assertions per target: `control_reason((lex, real))
is not None` equals the oracle, AND `"permission_edit" in confine(Write ...)` equals the oracle (no other protected entry can match the
generated names, so the wiring must agree too). Result: 3,000 / 3,000 agree (1,185 protected, 1,815 not; the test requires between 10%
and 90%).

Real-git oracles (git 2.43.0, global/system config disabled): `git rev-parse --git-dir --git-common-dir --git-path hooks` equals the
resolver's gitdir, common dir and hooks dir for a normal repo with an absolute hooksPath, a linked worktree and a `--separate-git-dir`
repo with a relative hooksPath. 300 random marker subsets: whenever git accepts the directory as a gitdir, the resolver calls it one. 600
generated configs: whenever git and the parser both accept, the parsed entries are equal; the parser never accepted a config git
rejected (counted, must be 0); a config git accepts and the parser rejects parks (fail closed, counted only).

## Failing-before evidence (recorded)

`tests/test_gitdir.py` copied into a `git archive` export of `<private-sha>` and run there (`python3 -m unittest tests.test_gitdir`):
47 tests, **20 FAIL on their own assertion (50 failures counting subtests: `allow within_policy` where `permission_edit`, or allow
where park, was expected), 2 ERROR (`core/gitdir.py` and this document absent), 17 skipped (resolver/parser/oracle/fuzz classes and
the budget-wiring test need `core.gitdir`), 8 pass** (the rows already closed: `.git/*`, case variants, worktree admin dir,
`alias -> .git`, pointer files, the hardlink, the open `.gitattributes` rows; plus look-alikes, plain workdir, boolean fsmonitor,
worktreeConfig=false and the L1 pin, which expect allow). Failing tests: separate gitdir, symlink alias, pointer store, commondir file,
hooks-manager dirs + effective hooksPath, submodule gitdirs, worktreeConfig, hooksPath relative/absolute, include/includeIf,
unparseable config, malformed pointer, pointer outside the workdir, symlink chain, case/Unicode, nested repos, bare repo, completing a
layout, program keys, `~` hooksPath, both views in `confine()`.

## Regression table (results)

`scripts/b0i_regression.py --compare <export of <private-sha>> <export of this tree> --baseline b0i` (both exported with `git archive`, the
arguments are directories): 55 cases, **47 same, 8 intended tightenings (c45-c52), unintended widenings: 0, expected tightenings
missing: 0**. New rows: c45 separate gitdir config, c46 symlink alias hook, c47 pointer store config, c48 `commondir` file, c49
effective hooksPath dir, c50 `.husky/`, c51 include fails closed (all `allow within_policy` -> `deny outside_grant` with grants
`{write_workdir}`, i.e. `permission_edit` needed), c52 unparseable config (`allow` -> `park gate_error`); c53 a plain file in a repo
with a hooksPath, c54 `.gitattributes` (both stay allow) and c55 `.git/config` (stays deny). The script now also fails when a case
listed in `TIGHTENED[baseline]` did not tighten. `tests/test_b0i_review.py` pins all 55 rows.

## Mutation results

`scripts/gitdir_mutation.py` (style of `scripts/h1_mutation.py`; modules: test_gitdir, test_b0i_review, test_b0b_review,
test_autonomy_gate, test_b0c_review): **41 mutants, 41 KILLED, 0 documented equivalent, 0 not killed.**

| Group | Mutants | Result |
|---|---|---|
| wiring | w01 wiring removed, w02 lexical view only, w03 real view only, w04 budget not passed | 4 KILLED (`Wiring.*`, probe rows, fuzz) |
| name rules | n01 pointer names, n02 hook-manager dirs, n03 `.git` component, n04 names not folded | 4 KILLED |
| gitdir by content | c01 three markers needed, c02 HEAD not required, c03 would-be entry ignored, c04 entry type ignored, c05 marker type ignored, c06 entry not folded | 6 KILLED (look-alike, completing-a-layout, case/Unicode, fuzz) |
| enclosing repositories | r01 pointer not followed, r02 repo gitdir dropped, r03 commondir not read, r04 repo commondir dropped, r05 dangling `.git` raises, r06 FIFO `.git` accepted, r07 fail reason ignored | 7 KILLED |
| config semantics | s01 include, s02 worktreeConfig, s03 hooksPath ignored, s04 hooksPath relative to the gitdir, s05 first hooksPath wins, s06 `~` hooksPath accepted, s07 core.worktree ignored, s08 programs ignored, s09 bare command treated as a file, s10 unsplittable program allowed, s11 credential `!` kept, s12 hooks compare not folded | 12 KILLED (s04 also by the real-git oracle) |
| parser and bounds | p01 unterminated quote, p02 bad escape, p03 key before section, p04 comment inside quotes, p05 subsection lowercased, b01 size cap, b02 depth cap, b03 budget not called | 8 KILLED |

## NOT verified

- Bash/PowerShell writes and the B13 runner (not built). The runner must call `gitdir.control_reason` itself (S1b); nothing enforces
  that yet.
- Runtime exploitability: no executor is wired (AUT-11); "HIGH once wired" is reasoning, as in the probe.
- `.gitmodules` `update=!cmd` behaviour; git versions other than 2.43.0; macOS/Windows and case-insensitive filesystems; non-CPython.
- The program-key list against real repositories' configs (as BACKLOG AUT-19 says for the runner's allowlist).
- Independence: same model family wrote the probe, the fix and the tests. An independent re-review is the BACKLOG closing condition.

## S1c2: code-bearing config by resolution (G4) and directory mutations (G5)

Status: beta. Scope: the two gaps 0.25.15 (`<private-sha>`, AUT-64) left, raised as R15-1 and R15-2 in cross-vendor review R15 of the B13 design
(design v4 3.5/3.6, G4/G5, P0, residual R-EXEC; maintainer decision 2026-12-09, design 11 Q14a). Same family of finding as above: the agent
writes code that a human or git later runs outside the sandbox. Written and tested by the same model family (Opus): weaker evidence than
a review by another vendor; nothing here is vendor-independent, and the kit makes no stability claim.

What 0.25.15 did (maintainer probe on `<private-sha>`): a local `core.fsmonitor=./tools/watch-status` protected THAT file only; a script it sources
(`tools/lib.sh`) stayed `allow`; `core.hooksPath=tools/hooks` protected the hooks dir only; a local `core.pager=less` was not flagged;
global/system config was not read (L3); no function existed for a directory mutation.

### G4. Code-bearing config, flagged by RESOLUTION of the value

- **Options.** (a) Protect each named helper file (0.25.15): misses interpreter arguments and sourced dependencies (design P8c). (b) Flag
  a repository whenever ANY code-bearing key exists in any scope (design v4 as first written): a human's global `core.pager=less -R`
  or `credential.helper=store` would flag every repository on the host (false-positive rate plausibly high). (c) **Flag by the scope
  and by what the value RESOLVES to (maintainer answer Q14a).**
- **Chosen: (c).** Per scope:
  - **(e) local scope** (`<commondir>/config`; `config.worktree` is never needed because `extensions.worktreeConfig` already fails
    closed): the agent can write it, so it is the attack channel. EVERY code-bearing key with a non-empty value flags the repository
    (`fail_closed:local_code_key`): every typed write inside its worktree is `permission_edit`. Exceptions: a boolean `core.fsmonitor`
    (git's built-in daemon) and a boolean `pager.<cmd>`, an empty value (it runs nothing; a `credential.helper =` reset), a plain
    (non-`!`) alias, and known non-code keys of code-bearing sections (`filter.*.required`, `credential.username`, `submodule.*.url`,
    `diff.*.binary`, ...). `core.hooksPath` stays supported (its directory is a named root).
  - **system and global scope** (set by a human outside the worktree and outside every write grant): each program value is resolved.
    (a) A value that names only programs outside every agent-writable root does NOT flag: a bare command (`less -R`, `vim`, `store`,
    `cache --timeout 3600`, `osxkeychain`, `git-lfs clean -- %f`, `gpg2`), an absolute path outside the workdir
    (`!/usr/bin/gh auth git-credential`), `~/` expanded with `HOME`. (b) A word that names a file (the program when it holds a `/`, an
    interpreter's script argument even when bare, `sh w.sh`, any argument holding a `/`) and resolves into a worktree or a writable root
    makes THAT file a protected resource (`config_program`), plus the scripts it sources (below). **Correction (R1 F4, 0.25.20):**
    until 0.25.19 "any argument holding a `/`" skipped option words without `=` (`ssh -F/p`, `less -k/p`) and every `scheme://` word
    (`file:///p`); since 0.25.20 attached option values and `file://` URLs are resolved and an ambiguous option word (`-Fx/y`) fails
    closed (section "R1 fixes"). A RELATIVE path resolves against the
    worktree top only for keys git runs from the top (`core.fsmonitor`, `filter.*.clean|smudge|process`, `diff.*.command|textconv`,
    `diff.external`, `merge.*.driver`, `mergetool.*/difftool.*.cmd|path`); for the others (pager, editor, ssh, askpass, credential
    helper, gpg, ...) git runs it in the caller's cwd, so it cannot be resolved and flags the repository. (c) A shell string flags: a
    value holding any of ``| & ; < > ( ) $ ` \ * ? [ ] { } ! #`` or a newline, an unbalanced quote, a leading `VAR=` word, `~user`,
    an interpreter with inline code (`sh -c`, `bash -ec`, `python3 -c`, `perl -e`, `node -e`, any interpreter option outside a short
    safe list), a `!` alias, a `!` `submodule.*.update`, an `ext::` URL (as `remote.*.url`/`pushurl` value or as the rewrite target
    `url.<ext::...>.insteadOf`). (d) An unknown key in a code-bearing section flags. A credential helper's leading `!` is a shell
    snippet to git; it is resolved like any other value (so `!/usr/bin/gh auth git-credential`, which `gh auth setup-git` writes,
    does not flag every repository); a `!` alias flags in every scope, as the maintainer decision lists it.
  - `include`/`includeIf` in system or global config flag every repository (`fail_closed:include`), as in local config.
  - The effective `core.hooksPath` is the LAST of system, global and local (local wins); a global relative value resolves against
    each worktree top (git runs hooks there); a global `~/` value expands with `HOME`; empty, `~user` or `~` without HOME fails closed.
- **Sourced scripts (bounded).** Each protected program file inside a worktree top or a writable root is read (at most
  `MAX_SCRIPT_BYTES` = 64 KiB, at most `MAX_SCRIPTS` = 32 per call; over either: the repository is flagged
  `fail_closed:script_budget`); a binary (NUL byte, not UTF-8) names nothing. Per line, with `shlex` (punctuation-aware): the argument
  of `.`/`source`/an interpreter at command position, and every word holding a `/`, are references; each is protected relative to the
  worktree top AND to the script's own directory (over-protection is the cheap side). A dynamic reference (`$`, a backtick, a glob) or a
  line that does not tokenise flags the repository (`fail_closed:script_unresolved`). Depth: the configured program and the scripts it
  names are scanned (`SOURCE_DEPTH` = 2); what those name is protected but not scanned further. This is a heuristic over arbitrary
  programs, not a parser of them: what a script reads through a variable, `python` imports, `npm`/`make` targets and the like are
  R-EXEC.
- **Discovery of the system/global files** (`gitdir.scope_files`, git 2.43.0 semantics, matched by a real-git differential): system =
  `$GIT_CONFIG_SYSTEM`, else `/etc/gitconfig` (git's `ETC_GITCONFIG` for a distribution build), skipped when `GIT_CONFIG_NOSYSTEM` is a
  true boolean (a value git cannot parse reads the file: more config can only add protection); global = `$GIT_CONFIG_GLOBAL` ALONE when
  set (even empty), else `$XDG_CONFIG_HOME/git/config` (`$HOME/.config/git/config` when XDG_CONFIG_HOME is unset or empty) then
  `$HOME/.gitconfig` (none when HOME is unset). Only these environment variables are read; nothing is searched; a missing file, an empty
  name and the null device have no entries; anything else that is not a regular file, or a file that does not parse, raises
  `GitdirError` (park). Only git config files are read, never printed: the parser's errors carry a line number only (no value, no path;
  tested). `GIT_CONFIG_COUNT`/`GIT_CONFIG_PARAMETERS` and `-c` are not read (L3).
- **Where a flag applies.** Only to paths inside a repository's worktree (an enclosing `.git`): a system/global flag does not touch a
  path outside every repository. An absolute program file of a system/global value (and what it sources) is protected wherever it is.
- **Wiring.** `confine()` passes its write roots (`allowed`) as `writable`; nothing else changed in the gate, no registry change.

**The code-bearing key list** (derived from the git 2.43.0 documentation; **not an audit of git's source**; `kind_of` in
`core/gitdir.py`; `*` = any subsection):
`core.fsmonitor` (unless boolean), `core.sshCommand`, `core.askPass`, `core.editor`, `core.pager`, `core.gitProxy`,
`core.alternateRefsCommand`, `sequence.editor`, `pager.*` (unless boolean), `alias.*` (value starting with `!`),
`filter.*.clean`, `filter.*.smudge`, `filter.*.process`, `diff.external`, `diff.tool`, `diff.guitool`, `diff.*.command`,
`diff.*.textconv`, `merge.tool`, `merge.guitool`, `merge.*.driver`, `mergetool.*.cmd`, `mergetool.*.path`, `difftool.*.cmd`,
`difftool.*.path`, `credential.helper`, `credential.*.helper`, `gpg.program`, `gpg.*.program`, `gpg.ssh.defaultKeyCommand`,
`imap.tunnel`, `instaweb.httpd`, `instaweb.browser`, `instaweb.modulePath`, `help.browser` (the last five added by R1 F5, 0.25.20),
`interactive.diffFilter`, `uploadpack.packObjectsHook`, `remote.*.uploadpack`, `remote.*.receivepack`, `remote.*.vcs`,
`remote.*.url`/`pushurl` (value `ext::`), `url.*.insteadOf`/`pushInsteadOf` (`ext::` rewrite target), `submodule.*.update` (value
`!`), `sendemail.smtpServer`, `sendemail.sendmailCmd`, `sendemail.toCmd`, `sendemail.ccCmd`, `sendemail.headerCmd`, `web.browser`,
`browser.*.cmd`, `browser.*.path`, `man.viewer`, `man.*.cmd`, `man.*.path`, `init.templateDir`; plus a catch-all: a key ending in
`command`, `cmd`, `program` or `hook` in ANY section (except `core.hooksPath`), e.g. `trailer.*.command`/`cmd`.
**Code-bearing sections** (an unknown key flags): `filter`, `mergetool`, `difftool`, `credential`, `gpg`, `pager`, `alias`, `sendemail`,
`browser`, `man`, `submodule`, and `diff.<driver>` / `merge.<driver>` (with a subsection). A newer git that adds a program key to one of
these sections is caught; one that adds it elsewhere without a catch-all suffix is not (R-EXEC (c)). Not implemented from the design: a
registry-data exact-value allowlist (`git-lfs` values). Not needed for the global scope (a bare `git-lfs` resolves outside); a LOCAL
`git lfs install --local` flags the repository (a human approval per write).

### G5. Directory mutations: `dir_mutation_reason` (pure; no caller yet)

- **Options.** (a) Inside-check only (0.25.15 `control_reason` on each operand): misses `mv -n -T tools tools-old` then
  `mv -n -T staging tools` with `core.hooksPath=tools/hooks` (R15-1, design P8a; replayed here with real git). (b) Forbid every
  directory rename: breaks ordinary refactors. (c) **Two-way intersection with every protected root, plus a bounded descendant walk.**
- **Chosen: (c).** `gitdir.dir_mutation_reason(operands, check=None, writable=None, environ=None, walk_max=10000)` -> a reason or
  None, for every operand of a rename (source and destination) or mkdir. Per operand, three forms: lexical, its parent's realpath joined
  with its basename, its full realpath when it exists. Flagged when (1) `control_reason` flags a form (inside a root, equal to one, a
  flagged repository: the 0.25.15 rules plus G4), or (2) a protected root is inside or equal to a form (`dir_contains:<kind>`): the
  roots are, for every repository whose top is the form or an ancestor of it, its `.git`, gitdir, common dir, hooks dir in CONFIGURED form
  (normalised against the worktree top in the operand's own lexical form and the real top, kept when it does not exist yet) and in real
  form, and its program files; plus the absolute system/global program files and an absolute global hooks dir; or (3) the bounded
  descendant walk of a directory form (symlinks not followed; over `walk_max` entries: `GitdirError`, park) finds a `.git` entry, a
  `commondir`/`gitdir` file, a `.githooks`/`.husky` directory or a git-dir layout (`dir_descendant:<what>`).
- Typed writers cannot rename (no rename tool), so nothing calls it yet; S1b (bsh `mv -n -T` / `mkdir -p` operands) and the B13 runner's
  pre-exec re-run are to call it. Unit, fuzz and real-git tests only; no runner is wired.

### Limits (S1c2, stated)

- **L7 the resolution heuristics are not a shell.** The simple-command grammar, the interpreter/wrapper lists and the script scan are
  bounded heuristics. What a protected script reads indirectly, what a bare program reads from its cwd (an editor's local rc), and
  `PATH` entries inside a worktree are R-EXEC.
- **L8 G5 shares L1.** A repository whose hooks dir or program lies OUTSIDE its worktree (`core.hooksPath=../shared`) contributes that
  root only to operands under the repository; renaming `shared` from elsewhere is not seen (the descendant walk finds no `.git` there).
- **L9 environment stand-in.** The gate's environment names the system/global files (L3). A human who runs git under another account or
  with other variables sees other config. This is about the ENVIRONMENT only; the files the gate's environment names are themselves
  protected since 0.25.20 (L3, R1 F3).
- **L10 availability.** A repository with a local code-bearing key (`git lfs install --local`, a local `core.editor`) needs a human for
  every typed write in it. Not measured on real hosts (design S7 shadow replay is the place). Two hypothetical configurations illustrate it: a global config
  holding only a `credential.<url>.helper` that names a program outside every writable root does NOT flag a repository; a checkout
  whose LOCAL config holds a `credential.helper` is flagged, so every typed write into that checkout needs a human (G4 (e)).

### Residual R-EXEC (named, tracked, never fully closable)

The set of things git and the tools around it execute is open-ended: hooks and what hooks call, fsmonitor, filter/diff/textconv/merge
drivers, ssh/askpass/credential helpers, `!` aliases, submodule update commands, editors/pagers, attribute-selected drivers, and every
build/test script a human later runs (`make`, `npm test`). The kit protects what it names (gitdirs, hooks dirs, program files and the
scripts they source) and fails closed where config names a program it cannot resolve; it cannot protect (a) worktree code that a
human-reviewed hook or the human's own command runs explicitly, (b) the human's environment outside the kit (`PATH` inside a worktree,
shell rc, config changed after the decision), (c) git behaviour the list does not know outside a code-bearing section. Mitigation is
outside the kit: humans review the agent's diff before running it. BACKLOG row (owner kit team; closing: never fully closable,
tracked).

### Tests (red first)

`tests/test_gitdir_s1c2.py` (in `make adversarial`): acceptance (global `core.pager`/`core.editor`/`credential.helper` incl.
`store`/`cache`/`osxkeychain`/`!/usr/bin/gh ...`, a clean local config: every ordinary write stays `allow within_policy`), local scope
(fsmonitor helper, interpreter argument + sourced dependency, clean filter, textconv, `!` alias, 22 bare program keys, unknown keys,
booleans/empty values not flagged, paths outside the flagged repository), global scope (top-relative program, interpreter script + two
levels of sourced scripts, dynamic reference, absolute program in and outside a repository, cwd-relative program, shell strings, inline
interpreter code, oversized script, `!` alias, unknown key, include, `ext::` rewrite target, hooksPath relative / absent / overridden by
local / `~/`, system file + `GIT_CONFIG_NOSYSTEM`, HOME/XDG/`GIT_CONFIG_GLOBAL` discovery, a malformed global file parks and prints no
value), G5 (the ancestor-rename fixture with local and global hooksPath: BOTH moves flagged; absent root; alias forms; parent-realpath
form of an absent operand; unrelated siblings NOT flagged; inside/equal; descendant walk; whole repository; program roots; global
absolute roots; walk budget and validation; symlink entries not followed), units, and docs. Every test pins `GIT_CONFIG_GLOBAL`,
`GIT_CONFIG_NOSYSTEM`, `HOME` to temp files; `tests/test_gitdir.py` and `scripts/b0i_regression.py` now pin them too.

**Failing-before evidence.** The file copied into a `git archive` export of `<private-sha>` (0.25.15) and run there (`python3 -m unittest
tests.test_gitdir_s1c2`, the first 48 tests written): **41 of 48 fail (38 FAIL on their own assertion, 84 failures counting subtests;
3 ERROR: `dir_mutation_reason` absent, `scope_files` absent), 7 pass** (the false-positive guards, which expect allow: global
pager/editor/helper, `~/` credential file, local non-code keys, booleans/empty values, global flags outside every repository, local
hooksPath over global, no subprocess). Tests added after the code (each to kill a named mutant): absolute program outside every
repository with an absolute source (g28, w05), bare interpreter script / wrapper / script-dir reference (g15, g17, g22), inline code for
top keys (g16), oversized script (g23), `ext::` rewrite target with a bare value (g08), parent-realpath form (d04), global absolute
roots (d10), the roots walk budget (d13), a hooks dir reached through a symlink inside the operand (d03, added after the
first full mutation run).

**Updated 0.25.15 tests (intended tightenings, G4 (e)).** `test_gitdir.Extra.test_program_valued_config_keys`: `tools/other.sh`,
`less`, `checkout` in a repository whose local config holds `core.pager=less` etc. were `allow`, now `permission_edit`.
`Resolver.test_credential_helper_and_last_hooks_path_wins` (a local `credential.helper = !./bin/cred` flags the whole repository; the
last-hooksPath half moved to a repository without the helper) and `Resolver.test_unparsed_program_fails_closed` (reasons
`program_unparsed`/`program_home` became `local_code_key`).

### Fuzz oracle (S1c2)

`Fuzz.test_resolver_confine_and_dir_mutation_agree_with_the_generator_model`: seed 2026120901, 1,000 generated trees. Each tree: a
repository at the workdir top (85%) or none; a random local config (code-bearing keys: `core.pager`, an unknown `filter` key, a `!`
alias, a `core.fsmonitor` path; or non-code keys); a random global config (bare or absolute-outside programs on top/cwd keys,
`sh t/hN.sh` that sources `t/libN.sh`, top-relative `./t/pN`, cwd-relative or shell-string values, a `!` alias / unknown key / include,
an absolute program inside the workdir, a relative `core.hooksPath`). **The oracle** (`_oracle_write`, `_oracle_mutation`) reads only the
GENERATOR's record (which flags were written, which resources and hooks dir it named), never the filesystem or `core/gitdir.py`. Per
tree 3 write targets (`control_reason` AND `confine(Write)` must equal the oracle) and 2 mutation operands (`dir_mutation_reason`).
Result: **3,000 / 3,000 write decisions agree (1,551 protected, 1,449 not) and 2,000 / 2,000 mutation decisions agree (1,146 flagged,
854 not)**; the test requires 10%-90% on each side.

**Real-git differentials** (git 2.43.0, temp dirs, config environment pinned): (1) 200 seeded environments (HOME, XDG_CONFIG_HOME,
GIT_CONFIG_GLOBAL, GIT_CONFIG_SYSTEM set / empty / absent, GIT_CONFIG_NOSYSTEM true/false, files present or not): the files git reads
(`git config --list --show-origin`) equal, in order, the existing files of `scope_files()`: 200 / 200. (2) P8c replay: global
`core.fsmonitor = sh tools/w.sh`, `w.sh` sources `tools/lib.sh`; `git status` ran `lib.sh` (marker written), and the resolver protects
both files and not `src/a.py`. (3) P8a replay: local `core.hooksPath=tools/hooks`; after `tools -> tools-old` and `staging -> tools`
the next `git commit` ran the replaced hook (marker written); `dir_mutation_reason` flagged both renames before they happened.

### Regression table (S1c2)

`scripts/b0i_regression.py --compare <export of <private-sha>> <export of this tree> --baseline b0i` (both `git archive` exports, the
arguments are directories; <private-sha> = origin/main 0.25.16, B13 S1, which landed while this change was in review and carries <private-sha>):
**74 cases, 59 same, 8 same and already tight in the old tree (c45-c52, the 0.25.15 rows), 7 intended tightenings, unintended
widenings: 0, expected tightenings missing: 0.** (Before the rebase, against an export of <private-sha>: 63 cases, 48 same, 8 already tight,
7 intended tightenings, 0 / 0.) New rows (all `allow within_policy` on <private-sha> -> `deny outside_grant` with `permission_edit` needed,
except c72): c67 local `core.fsmonitor = sh tools/w.sh`, write of the sourced `tools/lib.sh`; c68 local clean filter, c69 local
textconv, c70 local `!` alias, c71 local `core.pager=less` (each: a write of `src/a.py` in that repository); **c72 global
`core.pager`/`core.editor`/`credential.helper` with a clean local config: stays `allow within_policy`** (the false-positive guard); c73
global `core.fsmonitor=./tools/watch-status`, write of that helper; c74 global `core.hooksPath=tools/hooks`, write of
`tools/hooks/pre-commit`. The B13 S1 rows c56-c66 are `same`. The script pins the git config environment per case
(`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL` = the null device or the case's file) and counts a listed tightening that the OLD export
already has (deny/park, unchanged) as "already tight" instead of missing (`_tight_kind`, unit-tested); it still fails when the new tree
admits a listed row. `tests/test_b0i_review.py` pins all 74 rows.

### Mutation results (S1c2)

`scripts/gitdir_mutation.py` (modules: test_gitdir, test_gitdir_s1c2, test_b0i_review, test_b0b_review, test_autonomy_gate,
test_b0c_review): **83 mutants, 83 KILLED, 0 documented equivalent.** 37 carried over from 0.25.15 (s08-s11 removed: the per-key program
heuristic they mutated is replaced by G4; w02-w04, r02, s04, b02, b03 re-anchored to the new text) and **46 new** (w05, g01-g32,
d01-d13). Full run on the S1c2 tree: 82 KILLED, 1 SURVIVED (d03, configured form of the hooks root dropped); it is NOT equivalent (a
`core.hooksPath=tools/hk` whose `hk` is a symlink to a dir elsewhere: moving `tools` re-points the hooks dir and only the configured form
lies inside `tools`), so a test was added and d03 re-run: KILLED. g16 was re-run after its anchor line gained a `trunc-ok` marker:
KILLED.

| Group | Mutants (new) | Result |
|---|---|---|
| wiring | w05 writable roots not passed by `confine()` | KILLED (absolute program outside every repository, its absolute source) |
| local scope | g01 local code keys ignored, g02 empty value flags | 2 KILLED |
| discovery | g03 system/global not read, g04 GIT_CONFIG_NOSYSTEM ignored, g05 GIT_CONFIG_GLOBAL does not replace, g06 XDG ignored | 4 KILLED (scope units, discovery tests, real-git differential) |
| global values | g07 unknown key resolved, g08 shell kind resolved, g09 include allowed, g10 unresolved allowed, g11 cwd-relative resolved at the top, g12 top-relative flags, g13 global flag not applied, g14 shell metacharacters not checked, g15 interpreter script not followed, g16 inline interpreter code allowed, g17 wrappers not unwrapped, g18 `~user` expanded | 12 KILLED |
| sourced scripts | g19 not scanned, g20 one level, g21 dynamic reference allowed, g22 script-dir reference dropped, g23 budget removed, g28 absolute program not scanned | 6 KILLED |
| hooksPath and roots | g24 global hooksPath ignored, g25 `~/` not expanded, g26 global overrides local, g27 absolute resources only in repositories | 4 KILLED |
| key table | g29 catch-all suffix dropped, g30 unknown keys not code, g31 boolean fsmonitor flags, g32 `ext::` rewrite target ignored | 4 KILLED |
| G5 | d01 contains-check removed, d02 one-way, d03 configured form dropped, d04 parent-realpath form dropped, d05 walk removed, d06 walk follows symlinks, d07 walk budget removed, d08 `.git` name in walk, d09 hook-manager dirs in walk, d10 global absolute roots, d11 inside check dropped, d12 layout in walk, d13 roots walk not budgeted | 13 KILLED (d03 after the added test) |

### NOT verified (S1c2)

- Any caller of `dir_mutation_reason` (S1b, the B13 runner): not built; the function is tested in isolation.
- The false-positive rate on real hosts and real repositories (design S7); no real host's config is reported here.
- The key list against git's source or git versions other than 2.43.0; `GIT_CONFIG_COUNT`/`-c`; a git built with another
  `ETC_GITCONFIG`; macOS/Windows; non-CPython.
- The script scan against real-world hook frameworks (husky, pre-commit, lefthook) beyond the name rules of 0.25.15.
- Independence: the same model family wrote the design reading, the code and the tests.

## S1b: the first caller of `dir_mutation_reason` (0.25.18)

B13 S1b (docs/autonomy/B13-S1-DECISIONS.md "S1b") wires the resolver into the bounded shell: every operand of a `write_worktree` call
(`mv -n -T` source and destination, every `mkdir` operand) goes through `control_reason` (lexical, cwd-real and real forms) AND
`dir_mutation_reason` (lexical forms; it adds the realpath forms itself), and the cwd through `control_reason`. Typed writes are unchanged
(inside check only: they cannot rename). The resolver itself is unchanged in this release: no new name, layout or config rule. What the
S1c2 section above called "no caller yet" is now this one caller; the B13 runner's pre-exec re-run (S2a) is still to come. Seeded fuzz
(`tests/test_bsh_s1b.Fuzz`): typed writes and bsh `mv` destinations agree with the S1c2 generator model and with each other on every
generated leaf target (numbers in the B13 S1b results). Limits and NOT verified: as in the B13 S1b section and S1c2 above.

## S1c3: exact-value allowlist for code-bearing config (all scopes, local included)

Status: beta. Same family of evidence as S1c2 (written and tested by Opus; no cross-vendor review yet); no availability figure, no
independence and no stability claim is made here.

**Problem (L10).** S1c2 G4 (e) flags a repository whose own (local) config holds ANY code-bearing key. A repository set up by a
credential tool can carry a repository-local `credential.helper = !gh auth git-credential` (hypothetical example); a probe repository on the S1c2 code showed local `core.pager = less`,
`core.editor = vim` and that helper each flag the whole repository, so every typed write in it needs a human. `.git/config` itself is
already protected from typed writes (the agent cannot change the value), and an exact value naming a bare program outside every
agent-writable root is not the attack channel G4 (e) exists for.

- **Options.** (a) Keep G4 (e) as is: correct but defeats availability for every repository with a common local helper. (b) Resolve
  local values like system/global ones: a local value is agent-writable in the window before `.git/config` protection matters (a bsh
  rename, a future executor), and resolution is a heuristic (L7); too broad for the agent-writable scope. (c) A pattern/prefix allowlist
  (`gh auth *`, `less*`): one character of shell syntax turns a pattern match into code. (d) **An EXACT-VALUE allowlist as registry
  data, applied in every scope.**
- **Chosen: (d).** A config entry of a code-bearing (`prog`) key whose COMPLETE value equals an allowlist entry does not flag
  (`gitdir.allowlisted`). Everything else in S1c2 G4 is unchanged.
  - **Data.** `git_config_allowlist` in `core/data/capabilities.json` (the protected registry: kit installation, agent-unwritable, a
    typed write to it is `permission_edit`): a list of `{section, subsection, key, values}`. It is part of the canonical registry, so
    `policy_revision` changed once with this release (every earlier approval is invalid, as for any registry edit). An absent list is
    an empty allowlist. `autonomy_policy.git_allowlist(reg)` compiles it; `confine()` (typed writes) and `_bsh_write_caps` (bounded
    shell: cwd, `control_reason`, `dir_mutation_reason`) pass it as `allowlist=`. `gitdir.control_reason` / `dir_mutation_reason` /
    `global_state` called WITHOUT `allowlist` use an empty one: the strict S1c2 behaviour (fail closed by default).
  - **Validator** (`gitdir.allowlist_errors`, run by `registry_errors`; messages name the entry index and rule, never a value): at most
    16 entries, 8 values each, 128 characters per value; lowercase section/key names; subsection null or short printable without
    quote/backslash; no duplicate `(section, subsection, key)`; never `include`/`includeIf`/`extensions`/`alias`/`pager` sections,
    `core.hooksPath`, `core.worktree`; the key must be a program key (`prog`) of the S1c2 list or a known non-code key of a
    code-bearing section (`filter.<d>.required`, value `true`/`false` only); every value non-empty, no leading/trailing whitespace, no
    whitespace run, single spaces between words, every word in `[A-Za-z0-9%-][A-Za-z0-9%._+:,@=-]*` (no `/`, `~`, quote, glob,
    regex or shell character), the program word bare (no `VAR=` prefix, not an interpreter such as `bash`/`python3 -u`, not a wrapper
    such as `env`), a leading `!` only for `credential.helper`, and `resolve_command(value)` must name no file. No glob, regex,
    prefix or trim semantics exist anywhere: the compiled form is a frozenset of `(section, subsection, key, value)` tuples.
  - **Matching.** Section and key compare lowercased (the parser lowercases them, as git does); the subsection compares exactly (git:
    case-sensitive; the deprecated `[filter.LFS]` form is lowercased by git and by the parser alike); the value compares exactly AFTER
    git's own unquoting (what git runs: `pager = "less"` and a trailing unquoted comment equal `less`; a quoted trailing space does not).
    A value-less key (`[credential] helper`) never matches. A subsection key that differs (`credential.<url>.helper`) is not the entry.
  - **Multi-valued and last-one-wins.** Every config entry is judged on its own: for a multi-valued key (`credential.helper`) EVERY
    value must be allowlisted; for a last-one-wins key (`core.pager`) an earlier, overridden value must be allowlisted too (git would
    not run it, but the kit does not model override order; over-protection is the cheap side). A later same-key override that is not
    allowlisted flags. An empty value still runs nothing (S1c2).
  - **Still fail closed:** `include`/`includeIf` in any scope (a value reached through an include is never seen, so the repository is
    flagged), `extensions.worktreeConfig`, an allowlisted key next to ANY other code-bearing key (the other key flags), every near miss:
    `!gh auth git-credential; evil` (quoted: unquoted `;` starts a git comment, so the unquoted form IS the exact value to git), a
    trailing/leading space inside quotes, `!/tmp/gh ...`, `!./gh ...`, `!gh  auth ...`, `!GH_HOST=x gh ...`, `!env ... gh ...`, an
    extra argument, a different case, no `!`, a prefix of the entry, `less -R`, `/usr/bin/less`, `LESS`, `vi`, `sequence.editor = vim`,
    `[filter "LFS"]`, `[filter "lfs2"]`, `git-lfs clean %f`.
  - **System/global scope.** The allowlist is applied there too; it changes no decision, because the validator admits only values that
    the S1c2 resolver already reads as naming no file (documented equivalent mutant a02).
- **Initial entries.** `credential.helper` = `!gh auth git-credential`, `store`, `cache`, `osxkeychain`; `core.pager` and
  `core.editor` = `less`, `vim`, `nano`, `cat` (bare program names: no path, no argument); `filter.lfs.clean` = `git-lfs clean -- %f`,
  `filter.lfs.smudge` = `git-lfs smudge -- %f`, `filter.lfs.process` = `git-lfs filter-process`, `filter.lfs.required` = `true`.
  The git-lfs strings are the ones `git lfs install` writes in git-lfs 3.x as documented by git-lfs (git-lfs-install(1)); they are
  **not an audit** of git-lfs and were not checked against an installed git-lfs binary (none was used).
  `filter.lfs.required` is not code (S1c2 never flagged it); it is listed for completeness of the standard block.

### Limits (S1c3, stated)

- **L11 PATH resolution (R-EXEC, AUT-69).** Every allowlisted value names a program by bare name, so git resolves it through `PATH`
  (`!gh ...` is a shell snippet: the shell resolves `gh` through `PATH`; `less`, `vim`, `git-lfs` likewise; `store`/`cache`/
  `osxkeychain` become `git credential-<name>` from git's exec path, then `PATH`). A `PATH` entry inside a worktree or another
  agent-writable root would make an allowlisted value run agent-written code. The kit does not read the human's `PATH`; this is a
  named residual under R-EXEC (AUT-69), **not closed** by S1c3.
- **L12 the value is trusted, not what it does.** `vim` reads a local `.vimrc`/modeline, `less` a `LESSKEY`/`LESSOPEN` from the
  environment, `gh` its own config and extensions: what an allowlisted program reads from the cwd or the environment is R-EXEC (L7).
- **L13 availability not measured.** The flagged share of real repositories with and without the allowlist is not measured here; a
  maintainer-side measurement script exists outside the kit and is run by a maintainer. No availability figure is claimed.

### Tests (red first)

`tests/test_gitdir_s1c3.py` (in `make adversarial`): acceptance (every allowlisted local value alone and all together, multi-valued
helper, git case rules and unquoting, global scope, a bsh `mv` in an allowlisted repository), near misses (each flags), the routes caught
before next to an allowlisted value (fsmonitor helper, sourced dependency, non-lfs clean filter, textconv, `!` alias, hooksPath dir and
its rename through `dir_mutation_reason`), no-allowlist = strict S1c2, registry (exact initial entries, kit-installation data, validator
refusals incl. glob/regex/prefix/whitespace/path/env prefix/interpreter/wrapper/budget, messages without value, policy_revision),
matcher units, and a seeded fuzz (1,200 generated local configs, seed 2026120931: allowlisted values, near-miss mutations, subsection
variants, neutral keys, include and fsmonitor; the oracle is the generator's own record, checked through `control_reason` with and
without the allowlist, `confine()` and `dir_mutation_reason`).

**Updated S1c2 tests (intended relaxations).** `test_gitdir_s1c2.LocalScope.test_bare_program_keys_flag_too` now uses `less -R`,
`vim -f`, `store --file x` (the bare values are allowlisted); `test_paths_outside_the_flagged_repository_are_unaffected`,
`G5.test_whole_repository_top_and_flagged_repo` and the S1c2 fuzz generator (shared by `test_bsh_s1b.Fuzz`) use `pager = less -R` for
their flagged local value. The regression row c71 (`core.pager = less`) moved from `_S1C2` (TIGHTENED) to `RELAXED`; c92 keeps its old
meaning with `less -R`.

**Failing-before evidence.** `tests/test_gitdir_s1c3.py` as first written (20 methods) run on a worktree at `<private-sha>`
before any code change (`python3 -m unittest -v tests.test_gitdir_s1c3`): **15 of 20 methods fail or error (81 failures and 52 errors
counting subtests)**; the 5 that pass are the strictness guards that hold on the old code too (every near miss flags, global scope
unchanged, policy_revision covers a registry edit, a validator message carries no value, no subprocess in the resolver). Added after the
code: `test_the_budgets_are_exact` and a 17-DISTINCT-entry budget case (a16 survived the first run because the 17 identical entries were
refused as duplicates first), the bare-shell/stdin-interpreter, `alias`/`pager` section and earlier-overridden-value cases (to kill
a09, a15, a19).

**Regression (results).** `scripts/b0i_regression.py --compare <export <private-sha>> <export of this change> --baseline b0i` (git archive
exports): 99 cases, 62 same, 32 same and already tight in the old tree, **5 intended RELAXATIONS** (c71 local `core.pager = less`, c93
local `credential.helper = !gh auth git-credential`, c94 local `core.editor = vim` + `core.pager = less`, c95 the standard git-lfs block,
c98 a bounded-shell `mv` in such a repository), **unintended widenings 0**, tightenings missing 0, relaxations missing 0. c92, c96, c97,
c99 (`less -R`, the `; evil` near miss, an allowlisted key next to a local fsmonitor helper, a `credential.<url>.helper`) stay deny.

**Mutation (results).** `scripts/gitdir_mutation.py` (modules now include `tests.test_gitdir_s1c3`), full run on this
change: **104 mutants (83 carried over, w01-w05/g01 re-patched for the new call text; 21 new a01-a21), 102 KILLED, 2 documented
equivalent, 0 not killed.** a01 local allowlist ignored, a03 prefix match, a04 value trimmed, a05 subsection case-folded, a06 subsection
ignored, a07 value case-folded, a08 key-only match, a09 an allowlisted value resets an earlier flag, a10 `confine()` does not pass the
allowlist, a11/a12 the bounded shell does not pass it (control / dir-mutation), a13 validator not called, a14 compile does not validate,
a15 interpreter/wrapper check dropped, a16/a17 entry/value budget removed (a16 after the test fix above), a18 duplicate entry accepted,
a19 refused sections dropped, a20 the allowlist not kept for repositories: KILLED. **Equivalent:** a02 (allowlist skipped in
system/global scope: the validator admits only values the S1c2 global resolver already reads as naming no file, so no decision changes;
kept so the allowlist applies in every scope by construction) and a21 (whitespace-edge/run rule dropped: such a value splits into an
empty word that the per-word pattern refuses; kept as the explicit rule). `tests/b13_mutation.py` s03/s04/s07/s13 re-patched and re-run:
s04, s07, s13 KILLED, s03 the documented equivalent from S1b. Adversarial differential (git 2.43.0, temp file, pinned environment):
`git config -f --list` and `gitdir.parse_config` give the same 10 entries for the near-miss spellings (unquoted `; evil` is a comment,
a quoted trailing space is kept, a double space is kept, a line continuation joins, `[filter.LFS]` is `filter.lfs`, a tab becomes one
space).

### NOT verified (S1c3)

- No cross-vendor review of the allowlist entries, the validator or the matcher (same family: Opus wrote code and tests).
- The git-lfs strings were not compared against an installed git-lfs (none was used) nor against git-lfs source.
- Whether `gh auth setup-git` writes the subsection-free `credential.helper = !gh auth git-credential` on every gh version (some write
  `credential.<url>.helper` with an absolute path; those still flag locally or resolve globally as in S1c2) was not checked.
- The flagged share on real repositories (AUT-71): not measured here; the maintainer-side script is run by a maintainer.
- `PATH` contents of the human's shell (L11) and what an allowlisted program reads (L12) are outside the kit.

**Readiness rows (group "14 S1c3")**

| Pass / class | Protecting test id(s) | Status | Outstanding assumption / owner / condition |
|---|---|---|---|
| 14 S1c3 exact allowlisted local values do not flag | `test_gitdir_s1c3.Acceptance`, `.Fuzz`; regression c71, c93-c95, c98 (RELAXED) | relaxed at the decision layer (reviewed delta) | availability effect not measured (AUT-71); same-family only |
| 14 S1c3 near misses, include, other code keys still flag | `test_gitdir_s1c3.NearMisses`, `.Matcher`, `.Fuzz`; regression c92, c96, c97, c99 | fixed at the decision layer | PATH resolution of the bare program is R-EXEC (L11, AUT-69) |
| 14 S1c3 registry data + validator | `test_gitdir_s1c3.Registry` | closed for the listed refusals | entries are not an audit of git-lfs/gh; independent review pending (AUT-71) |

## R1 fixes: findings F1-F6 of the same-family review R1 (0.25.20)

Status: beta. The review (GITDIR-R1, on `<private-sha>`, 0.25.19) and this fix are both by the same model family (Opus): this
is same-family evidence only, not a vendor-independent review, and no availability, independence or stability claim is made. The
allowlist (`git_config_allowlist`) is unchanged: no entry added or widened. Each finding was reproduced on `<private-sha>` through the real gate
(review repro scripts r1-r7) before any code changed.

### F1 (HIGH): a bounded-shell `mkdir` completed a git directory layout

- **Finding.** `Write x/hooks/pre-receive`, `Write x/HEAD`, then bsh `mkdir -p x/objects x/refs` were all `allow within_policy`; `x` was
  then a bare repository whose agent-written hook ran on a human `git push` to it. Cause: `_reason` counted the entry a path creates as
  a FILE (`child_is_dir = i < len(parts) - 1`), and each operand was judged against the pre-call filesystem alone.
- **Options.** (a) A boolean "leaf is a directory" per path: fixes `mkdir` but not operands that complete a layout only together.
  (b) **A `created=` list on `control_reason` and `dir_mutation_reason`: every (absolute path, is_dir) the WHOLE call creates; each
  path's leaf takes its kind from it and every ancestor counts the created entries under it.** (c) Forbid `mkdir` of marker names
  (`objects`, `refs`, any case): a name rule again, and it would refuse ordinary `mkdir docs/refs`.
- **Chosen: (b).** `autonomy_policy._bsh_created` builds the list from the one matcher's operands in the three forms (lexical from the
  workdir, lexical from the cwd's realpath, realpath): each `mkdir` operand and all its ancestors are directories (`-p` creates the
  missing ones; an existing ancestor counted again changes nothing); a `mv -n -T` destination has the source's type (a directory, a
  file, or `None` = either type for a symlink or an absent source, matched against both marker types). The `mv` source disappears;
  ignoring that only counts MORE as present (over-protection). Kinds are matched NFKC+casefolded like every other comparison; the same
  path given with two kinds is either. A malformed entry raises `GitdirError` (park). Typed writes pass nothing (their leaf is a file).
- **Why.** It is the smallest change that makes the S1b statement true as written ("every operand goes through the same check") for
  directory-creating calls, and it keeps the resolver the single place that knows the layout rule.
- **Controls kept.** The two-call variant (caught on the second call) and the non-leaf variant (`mkdir -p x/objects/pack x/refs/heads`)
  stay caught; `mkdir -p src/pkg/tests`, `mkdir -p objects refs` at a top without `HEAD`, a FILE moved onto `x/objects` next to `x/HEAD`
  stay allowed. For the current bsh table (`mkdir`, `mv -n -T`) the sibling union adds no decision of its own: a layout needs a `HEAD`
  FILE, which `mkdir` cannot create and `mv` creates alone (one destination); the union is tested at the resolver API
  (`F1Resolver.test_sibling_operands_see_each_other`) for future rules that create several entries.

### F2 (MEDIUM): an absolute system/global `core.hooksPath` outside every repository

- **Finding.** With the human's global `core.hooksPath` an absolute directory inside the write root but outside every repository,
  `Write shared-hooks/pre-commit` and bsh `mv -n -T stage.sh shared-hooks/post-checkout` were allowed (only renaming the directory was
  caught); the agent's hook ran on a human commit in an unrelated repository. `_reason` checked `g["abs_res"]` outside repositories but
  never the global hooks dir, while `_roots_for` listed it: the two checks disagreed.
- **Options.** (a) Check it in `_reason` with its own expansion code. (b) **Compute it once in `global_state` (`g["abs_hooks"]`: the
  absolute or `~/`-expanded value, lexical and real form) and use that one list in BOTH `_reason` and `_roots_for`.**
- **Chosen: (b)**, so G5 and the inside check cannot drift apart again; `F2Differential` asserts, for inside / equal / ancestor /
  sibling operands, `control_reason` = `hooks_path` iff `dir_mutation_reason` = `hooks_path`, and ancestors give `dir_contains:hooks_path`.
  The directory is protected for every path, in or outside a repository, including inside a repository whose LOCAL hooksPath overrides
  it (it is still every other repository's hooks dir). A relative global value stays per repository (it names no directory outside one).

### F3 (MEDIUM): the system/global config files themselves

- **Finding.** `~/.gitconfig` symlinked into a dotfiles workdir, or `GIT_CONFIG_GLOBAL` naming a file there: `Write dotfiles/gitconfig`
  was allowed; an agent-written `core.fsmonitor` then ran on `git status` in an unrelated repository.
- **Chosen.** `global_state` records `g["config_files"]`: for every file `scope_files` names (system unless `GIT_CONFIG_NOSYSTEM`, XDG,
  `~/.gitconfig`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, exactly as git 2.43.0 resolves them), its lexical form and its realpath
  (the final symlink target), present or not (creating it is a write). A path inside one is `config_file`; `_roots_for` lists them as
  roots (renaming the directory that holds one is caught). An intermediate symlink hop needs no entry: every write or rename of it is
  also judged on its realpath form, which is that target (tested: `test_symlink_hops_are_protected_too`). **Out of scope, stated
  (L14):** files that a system/global config INCLUDES. An `include`/`includeIf` there still flags every repository (fail closed), but
  the included file is not protected outside repositories; the same holds for `GIT_CONFIG_COUNT`/`-c` (L3).

### F4 (MEDIUM): path words inside attached options and `file://` URLs

- **Finding.** Global `core.sshCommand = ssh -F<wd>/ssh_config`, `core.pager = less -k<wd>/keys` and `diff.x.textconv = tool --cfg
  file://<wd>/t.cfg` named no file to the resolver (`_command_words` skipped `-` words without `=` and every `://` word; `_script_refs`
  skipped `-` words): `Write ssh_config` was allowed and the agent's `ProxyCommand` ran on `git ls-remote`.
- **Options.** (a) Treat every option word holding `/` as unresolvable (fail closed): simple, but flags every repository for common
  forms like `-F/etc/x`. (b) **Resolve the attached value where the form is unambiguous, fail closed where it is not.**
- **Chosen: (b)** (`_arg_paths`, shared by `_command_words` and `_script_refs`): `--opt=V` and `-oV=W` take the part after the first
  `=`; `-XV` takes `V` when it starts with `/`, `~`, `./` or `../`; any other option word holding `/` or `~` (`-Fx/y`: an attached
  relative path or a flag cluster?), a long option without `=` holding `/`, and an option value that is itself an option (`--a=-b/c`)
  fail closed. Then per piece: a `file://` URL names its absolute path (a host, a relative form or a `%` escape fails closed), another
  `scheme://` URL names no local file, `://` anywhere else fails closed, and a piece holding `/` (or starting with `~`) is a path plus
  every `=`/`,`/`:`-separated part of it that starts with `/` or `~` (`key=/p`, `a:/p`; over-protection is the cheap side). A bare `/`
  argument (`cut -d/`) protects every path: an accepted false positive (fail-closed direction).
- **Fuzz.** `F4Fuzz` (2,000 generated values, seed 20261210): each generated word carries its meaning by construction (names this
  absolute or relative path, names nothing, or is ambiguous); the oracle is that model, never the resolver. Ambiguous -> the resolver
  must return None; otherwise it must return every modelled path.

### F5 (LOW): program keys missing from the list

- **Chosen.** `imap.tunnel`, `instaweb.httpd`, `instaweb.browser` (the review's three), plus `instaweb.modulePath` (a directory of
  modules Apache loads: code) and `help.browser` (a browser tool name, like the already-listed `web.browser`) are program keys.
- **Re-derivation (not an audit of git's source).** Source: `git help config` / git-config(1) of git 2.43.0 (616 key
  headings). Checked: every heading whose name contains command, cmd, program, hook, helper, path, tool, editor, browser, viewer, tunnel,
  httpd, proxy, askpass, filter, exec, shell, script, driver, pager or sign, and every heading whose description says command, program,
  executable, script, shell, run, invoke, helper, binary, tool, browser, editor, pager, viewer, daemon, tunnel, httpd or hook (about 230
  headings read). Judged NOT code and not added: `gitcvs.dbDriver` (a Perl DBI driver NAME, loaded from Perl's own path),
  `help.htmlPath`, `http.proxy`/`remote.*.proxy` (URLs), `user.signingKey` (a key or key path read, not run), `gpg.ssh.allowedSignersFile`,
  `blame.ignoreRevsFile`, `fsck.skipList`, `gitcvs.logFile`, `format.signatureFile`, `trace2.*Target` (written, not run),
  `notes.rewrite.<command>` (a boolean per command). Already covered: `gc.recentObjectsHook` and `guitool.*.cmd` (catch-all suffix),
  `sendemail.<identity>.*` (the sendemail table). Not checked: git-gui/gitk/git-p4/git-svn keys documented only in their own man pages,
  keys of git versions other than 2.43.0, and behaviour of git's source beyond its documentation.

### F6 (LOW): maybe-bool parsing

- **Chosen.** `_bool` follows git's `git_parse_maybe_bool` (git 2.43.0): no `=` -> true, empty -> false, `true/yes/on` and
  `false/no/off` compared ASCII case-insensitively WITHOUT stripping whitespace, `1`/`0` as integers. Any other form git reads as an
  integer (` 1`, `2`, `0x1`, `1k`) is NOT treated as a boolean here: it counts as a command (fail closed; over-protection only). So
  `core.fsmonitor = " on"` (a hook command to git) flags the repository locally, and is resolved as a program globally.

### Limits (R1 fixes, stated)

- **L14 include targets.** Files included by a system/global config are not protected outside repositories (F3); the include itself
  still flags every repository. BACKLOG AUT-72.
- **L15 unresolvable global hooksPath outside repositories.** A system/global `core.hooksPath` of `~user/...` (or `~` without HOME) fails
  closed for every repository (`fail_closed:global_hooks_path`) but names no directory, so nothing outside repositories is protected for
  it. BACKLOG AUT-72.
- L1-L13 otherwise unchanged (L1, L2, L3, L5, L9 narrowed above).

### Tests (red first)

`tests/test_gitdir_r1fix.py` (in `make adversarial`; module added to `scripts/gitdir_mutation.py`): F1 gate rows (the review repro, a single
leaf, inside a repository, the controls, a directory/symlink/file `mv` destination, ordinary mkdirs) and resolver units (`created=` leaf
kind, sibling union, two kinds, `dir_mutation_reason`, validation, `_bsh_created`); F2 gate rows (writes, mkdir/mv into it, rename,
`~/` and symlinked form, local override) and the `F2Differential`; F3 (symlinked `~/.gitconfig`, `GIT_CONFIG_GLOBAL`, XDG and an absent
`~/.gitconfig`, `GIT_CONFIG_SYSTEM`, symlink hops, no config in the workdir); F4 (review forms, ambiguous forms, remote URLs, script refs,
gate rows, fuzz); F5 (kinds, review repro global and local, docs); F6 (the bool table, whitespace values are commands, local repro).

**Failing-before evidence.** `tests/test_gitdir_r1fix.py` (38 methods, final form) copied onto a `git archive` export of origin/main
`<private-sha>` and run there (`python3 -m unittest -v tests.test_gitdir_r1fix`): **32 of 38 methods fail or error (64 failures and 10
errors counting subtests)**; the 6 that pass are the controls that hold on the old code too (two-call and non-leaf mkdir variants, a
FILE moved onto `objects`, ordinary mkdirs, a relative global hooksPath outside repositories, no config file in the workdir, remote URLs
and plain options). The review repros (kept in the maintainers' private notes, not reproducible here; run against this tree): r1 the `mkdir` step is
now deny `permission_edit` (was allow; the layout is never completed, the push finds no repository); r1b all three deny; r2 the write
and the `mv` into the global hooks dir deny (were allow), the rename deny (unchanged); r3 the three attached-option / `file://` writes
deny (were allow), the separate-word control deny (unchanged); r4 local `fsmonitor = " on"` flags the repository (was allow; `kind_of`
now "prog"); r5 the symlinked `~/.gitconfig` and the `GIT_CONFIG_GLOBAL` write deny (were allow); r7 `kind_of` "prog" for the three keys,
the global and local writes deny (were allow); r6 40/40 ordinary operations still allow within_policy; r8 0 bypasses. (r2-r7 then
perform the write themselves to show what git would do; that executor step is the script's, not the gate's.)

**Regression (results).** `scripts/b0i_regression.py --compare <export <private-sha>> <export of this change> --baseline b0i`, run with the
NEW script (111 cases): 101 same (incl. the rows already tight), **10 intended tightenings c100-c109** (F1 x2, F2 x2, F3 x2, F4 x2, F5,
F6: each allow -> deny outside_grant with `permission_edit`), c110/c111 controls same (allow), **unintended widenings 0, expected
tightenings missing 0**, relaxations missing 0. With the OLD script of `<private-sha>` (99 cases): 99 same, unintended widenings 0, expected
tightenings missing 0. `tests/test_b0i_review.EXPECTED` pins c100-c111.

**Mutation (results).** `scripts/gitdir_mutation.py` (modules now include `tests.test_gitdir_r1fix`), full run on the final tree:
**136 mutants (104 carried over, c03/c04/d11/d12/a12/a20 re-patched for the new code text; 32 new m02-m33), 134 KILLED, 2 documented
equivalent (a02, a21: unchanged from S1c3), 0 not killed.** New and KILLED: m02 created siblings ignored, m03 either-kind not matched,
m04 conflicting kinds (first wins), m05 `created` not validated, m06 the bounded shell passes no created set, m07 mkdir ancestors not
created, m08 a `mv` destination always a file, m09 a symlink source typed by lstat, m10 mkdir operands not created; m11 the absolute
global hooks dir not checked, m12 its `~/` not expanded, m13 its real form dropped, m14 G5 roots without it; m15 config files not
checked, m16 their real form dropped, m17 their lexical form dropped, m18 G5 roots without them, m19 missing config files skipped; m20
attached short option skipped, m21 ambiguous option skipped, m22 `--opt=` value skipped, m23 `file://` skipped, m24 `file://host`
accepted, m25 embedded `://` skipped, m26 separator parts dropped, m27 the old script-ref option rule, m28 an option inside an option
value accepted; m29-m31 the F5 keys dropped; m32 maybe-bool strips whitespace, m33 an empty value not false. Two mutants of a first run
SURVIVED and changed the code or the tests: m01 (the path's own leaf kind ignored) showed that the leaf lookup was redundant with the
created entries under the parent, so the lookup was removed (simplify, no equivalent kept); m17 survived because the XDG path under the
same home dir also caught the rename, so `test_renaming_the_directory_that_holds_the_config_name` now pins XDG elsewhere. A first full
run was discarded: the pinned regression table (`tests/test_b0i_review.EXPECTED`) lacked c100-c111, so every mutant "died" on it.
`tests/b13_mutation.py` s03/s04/s07/s13 re-patched (the operand calls now pass `created=`) and re-run: s04, s07, s13 KILLED, s03 the
documented equivalent from S1b.

**Readiness rows (group "15 R1 fixes")**

| Pass / class | Protecting test id(s) | Status | Outstanding assumption / owner / condition |
|---|---|---|---|
| 15 F1 mkdir / directory mv completes a layout | `test_gitdir_r1fix.F1Mkdir`, `.F1Resolver`; regression c100, c101, c110 | fixed at the decision layer | same-family only; dangling-pointer variant not run (AUT-64) |
| 15 F2 absolute global hooksPath outside repositories | `test_gitdir_r1fix.F2GlobalHooks`, `.F2Differential`; regression c102, c103, c111 | fixed at the decision layer | `~user` value outside repositories (L15, AUT-72) |
| 15 F3 system/global config files | `test_gitdir_r1fix.F3ConfigFiles`; regression c104, c105 | fixed at the decision layer | include targets (L14, AUT-72); environment stand-in (L3/L9) |
| 15 F4 attached options, `file://` | `test_gitdir_r1fix.F4Resolve`, `.F4Gate`, `.F4Fuzz`; regression c106, c107 | fixed at the decision layer | heuristic, not a shell (L7) |
| 15 F5 program keys | `test_gitdir_r1fix.F5Keys`; regression c108 | list re-derived from git 2.43.0 docs | not an audit of git's source (R-EXEC (c), AUT-69) |
| 15 F6 maybe-bool | `test_gitdir_r1fix.F6Bool`; regression c109 | fixed at the decision layer | integer forms other than 1/0 over-protect (stated) |

### NOT verified (R1 fixes)

- No vendor-independent review of these fixes (the review and the fix are both Opus); AUT-64 stays open.
- The F1 dangling-pointer variant (a commit in a worktree whose `.git` pointer names the completed `x`) was not run end to end.
- Case-insensitive filesystems (L6), git versions other than 2.43.0, macOS/Windows.
- The F5 key list is derived from git 2.43.0 documentation, not from git's source; keys documented only in git-gui/gitk/git-p4/git-svn
  pages were not read.
- How often real hosts have a global absolute hooksPath, a dotfiles workdir holding the global config, or attached-option program
  values (the F2-F4 preconditions); the false-positive effect of F4's fail-closed forms on real configs beyond the 40-operation sample.
- Any real executor or the B13 runner: only gate decisions were tested; the review repros perform the writes themselves.

## Link targets (0.25.27)

A file git reads through a symlink is judged by the link's target as well, whether the target exists or not (`os.path.realpath`,
non-strict, gives the target's name either way; the resolution walk of 0.25.25 still parks on an error other than absence):
- every symlink entry at the top of an enclosing repository's gitdir and common dir (`config`, `config.worktree`, `commondir`, `HEAD`,
  `hooks`, `info`, `objects`, `refs`, `packed-refs`, ...) and of their `info` directories (`attributes`, `exclude`, `sparse-checkout`):
  its target gets the reason of that directory (`repo_gitdir`, `repo_commondir`);
- the same for every nested gitdir under them: `worktrees/<id>` (git reads its `commondir`, `HEAD`, `config.worktree` from the linked
  worktree) and `modules/<name>` at any depth (a submodule's gitdir and its config), each with its own `info`, `worktrees`, `modules`:
  `repo_commondir`. The walk under `modules` does not follow links and stops at a directory holding `HEAD`;
- every symlink entry of each effective hooks directory (default `<commondir>/hooks`, a configured `core.hooksPath`): `hooks_path`;
- an ancestor's `.git` entry that is a symlink, to a directory or to a pointer file: `dotgit`;
- for every path, in or outside a repository: every symlink entry of an absolute system/global hooks directory (`hooks_path`), and every
  symlink under an absolute directory a system/global program value names, links inside not followed (`config_program`; for example
  `init.templateDir`, whose `hooks/*` links `git init` copies into each new repository as links).
`dir_mutation_reason` gets the same roots (an operand containing such a target). Each metadata directory is listed once per repository
(gitdir and common dir are often the same; duplicate hooks dirs are listed once). A listing error other than absence, a listing of more
than `DIR_WALK_MAX` entries, or more than `DIR_WALK_MAX` entries in the `worktrees`/`modules` walks together, parks `gate_error`; for the
global hooks directory and a global program directory that is EVERY write. Links git ignores (`.git/unused`, `hooks/x.sample`) protect
their target too, on purpose: a missed name is worse than an extra question.

Checked with git 2.43.0 in a scratch directory: git reads a dangling-then-written config target, a chain of links, a hooks directory
link, a hook entry link (default and `core.hooksPath` directories), an `info` link and an `info/attributes` link (`git check-attr`), an
`info/exclude` link, a common dir config link from a linked worktree, `worktrees/<id>/commondir` through a link, a submodule's
`modules/<name>/config` through a link (`git config --show-origin` in the submodule), `config.worktree`, a `.git` link to a pointer file,
a hook linked from an absolute global hooks directory, and a template hook link (copied by `git init`, run by `git commit`). A `HEAD` link
whose target is outside `refs/` makes git refuse the repository; its target is protected anyway (over-protection).

**Other system/global items checked.** The config files (`config_file`) and absolute program files (`config_program`) were already
protected in lexical and realpath form, dangling links included; an absolute hooks directory that is itself a link likewise. A relative
global `core.hooksPath` is a per-repository hooks directory (covered above). Files included by a system/global config stay L14 (AUT-72):
the include flags every repository, the included file outside repositories is not protected.

**Limits (stated).** A link target outside every enclosing worktree is the L1 limit (the walk goes up from the written path, so it never
visits the repository holding the link); pinned by `test_known_limit_a_link_target_outside_every_enclosing_worktree`. Symlinks in object
and ref storage (`objects/info/alternates`, entries under `refs/`) are not followed: git reads objects and refs through them, not config
or programs. A hook script that runs another worktree file by name (not a link) stays R-EXEC (AUT-69).

**Newly parks.** A write to the target of any such link, for example the shared files behind a hook symlinked from `.git/hooks` to a
tracked script (`.git/hooks/pre-commit -> ../../scripts/pre-commit`: editing `scripts/pre-commit` now needs a human), writes into a
directory that a gitdir entry links to, and the `gate_error` cases above (a hooks directory over 10000 entries parks every write in that
repository; an unlistable global hooks or template directory parks every write). Tests: `tests/test_gate_redteam.py`
`ResolverLinkTargets`, written first (first round 6 of 7 failing before the change; second round 5 of 6 new tests failing before it, the
hooks-limit pin already parked).
