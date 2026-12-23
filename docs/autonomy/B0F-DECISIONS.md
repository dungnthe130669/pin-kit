# B0F decisions: fifth independent review of the autonomy gate (target 0.25.5)

Three findings (2 HIGH, 1 MED). They are on NEW surfaces, not recurrences of the shell-binding class closed in B0E: the gate's own
import path, credential detection by content, and the execution context missing from the approval key. Each is closed by
`tests/test_b0f_review.py`. Its review reproductions FAILED on `<private-sha>` (0.25.4); see "Failing-before evidence" below.
After the fix they pass. "Closed" means closed for the gate/helper contract. The remaining work is in "What only a deployment can
close" below. Those items need a real executor, a separate uid or a read-only install, and each has a BACKLOG row with an owner and a
condition (AUT-41..AUT-46).

## F1. The installation must not be writable by the agent; the gate checks this and fails closed (finding 1, HIGH)

**Finding.** `confinement.protected` covered `core|policy|schemas|bin|adapters` under the kit root, but not importable modules at the
installation root itself. With workdir = the kit root, `Write hashlib.py` (or `sitecustomize.py`, or a `*.pth`) was `within_policy`
with only `write_workdir`. The next Python process that loads the gate puts the kit root ahead of the standard library (every
`bin/*` entry point and test does `sys.path.insert(0, KIT)`), so it imports the planted module before the gate can refuse anything.

**Interpreter evidence (a CPython 3.12 build, verified 2026-12-08 in a scratch directory):**
- `unicodedata`, `fcntl` and `errno` are built-in modules (`sys.builtin_module_names`). A `.py` file cannot shadow them: the builtin
  importer runs before the path finder. The review's `unicodedata.py` example is therefore not exploitable on THIS interpreter. The
  class still is: `hashlib.py` and `json.py` next to a script were imported instead of the standard library.
- `python3 script.py` puts the script's directory at `sys.path[0]`. `python3 -m pkg` puts the cwd there.
- `-I`, `-P` and `PYTHONSAFEPATH=1` each removed that entry (the planted `hashlib.py` was not imported).
- `-P` still honours `PYTHONPATH`: with `PYTHONPATH=.`, a `sitecustomize.py` in the cwd ran under `-P`. `-I` ignores `PYTHONPATH`
  and the user site (`sys.flags.isolated=1, safe_path=True, ignore_environment=1, no_user_site=1`).
- A `*.pth` in a `PYTHONPATH` directory was NOT processed. `.pth` files are read only in site directories.
- UNVERIFIED (not tested here): other interpreters and versions, Windows, embedded or frozen interpreters, and `-I` under `pip`-generated
  console-script wrappers.

**Options.**

| Option | What it closes | Cost / limit |
|---|---|---|
| (a) extend the protected regex to `^[^/]+\.py$` etc. | the repro names | name-by-name: namespace packages (a planted `jsonschema/` directory serves an optional import), `__pycache__/*.pyc`, extension modules, `.pth`, and any process of the agent's uid that is not the gate. Another whack-a-mole class |
| (b) the gate protects itself at run time (`-I`, import hooks, `sys.path` scrubbing) | nothing that runs first | `sitecustomize`, `.pth` and the interpreter's own start-up run before the gate's first line. Code cannot protect itself from code that runs before it |
| (c) **deployment requirement + start-up check that fails closed, plus the whole installation as protected data** | every overlap the gate can observe, fail closed | the gate now refuses to decide (`gate_error`, park) unless it is deployed correctly. On a host where the gate and the agent share one uid, every decision parks. That is intended: it is the honest state |

**Chosen: (c).** Three layers, none of which pretends to be the others:

1. **Start-up check (code, fail closed).** `autonomy_policy.deployment_errors(install_root, writable_roots, agent, gate_uid, facts)`
   is a PURE function over facts. `deployment_facts()` collects those facts with `lstat`/`listxattr` only. The facts cover the
   install root, its ancestors, every entry under it except `.git`, and every `sys.path` entry of the gate process together with its
   ancestors. `decide()` runs it before any classification; any error raises, so the result is a park with `gate_error` and never an
   allow. `deployment_check(ctx)` exposes the error list so an adapter can show why at start-up. The check refuses when:
   - the trusted context names no `agent` identity (`{uid, gids}`; required ctx field since 0.25.5);
   - the agent uid is 0, or the gate's effective uid equals the agent uid (no separate uid);
   - the install root is inside, or contains, any context root (workdir, log, checkpoint, agent_config);
   - any install entry, any ancestor of the install root or any `sys.path` directory is writable by the agent: the agent owns it,
     it is group-writable with a group in the agent's gids, or it is other-writable. An ancestor in a sticky directory counts
     only if the agent owns the child or the directory. A path that does not exist yet counts when its nearest existing ancestor
     is writable, because the agent could create it;
   - an entry carries a POSIX ACL (`system.posix_acl_access` / `_default`). Mode bits cannot evaluate it, so it fails closed;
   - an entry under the install root is a symlink (its target is not vouched for);
   - a fact needed for the decision is missing.
2. **Protected data (defence in depth).** The `kit_enforcement` entry (`core|policy|schemas|bin|adapters`) is replaced by
   `kit_installation` with `match: ""`. The WHOLE install root is protected, which covers every importable top-level module, package,
   namespace directory, `__pycache__` and extension module. As before, this applies to resolved targets, case/Unicode-folded aliases
   (`_fold`) and multiply-linked files. A new `python_startup_hooks` entry on the workdir root protects `sitecustomize`/`usercustomize`
   and `*.pth` in a workdir, which only matters if a deployment wrongly puts the workdir on an interpreter's path. Protecting the
   whole installation costs nothing in a correct deployment, because layer 1 already refuses an install inside the workdir.
3. **DEPLOYMENT.md** (`docs/autonomy/DEPLOYMENT.md`) lists what code cannot enforce: a read-only install outside every writable root,
   a separate uid for the gate, `-I` (or `-P` with a cleared environment) for the enforcement interpreter, no cwd on `sys.path`, and
   checkpoint/anchor store ownership. Each item is marked verified or UNVERIFIED.

**`bin/*` and `-I`.** No change to the shebangs. The `bin/*` scripts are not the enforcement process: nothing runs `decide()` from a
`bin/` entry point yet (AUT-11). `#!/usr/bin/env -S python3 -I` depends on `env -S`, and `pip`-generated console scripts ignore the
source shebang, so the change would not reach installed copies. The requirement is placed where it applies: the future gate process
must start with `-I` and add the install root to `sys.path` explicitly. That is DEPLOYMENT.md item D3, with BACKLOG AUT-43 (owner: kit
team, condition: B7 wires the gate into a process).

**Existing tests changed by this decision.** Three tests used the live kit as the workdir (`Box(workdir=KIT)`). They now assert two
things. First, the classification (`analyze`) still marks the write `permission_edit`. Second, `decide()` refuses to decide at all
(`gate_error`, park), because that deployment is invalid. Every test context now carries `agent: {uid: 65534, gids: [65534]}`, a
synthetic identity that is not the test runner's uid. The test modules that drive the gate import `tests/_deploy.py`. It runs the real
check on the real facts of the installation TREE, with the environment facts neutralised (ancestors reported root-owned 0755, no
`sys.path` facts). On the hosted CI runner the checkout sits under an ancestor the check finds agent-writable (observed in CI run
<private-ci-run>), a deployment the gate rightly refuses (D1). A dedicated test runs the unpatched collector and asserts that only
ancestor or `sys.path` entries may fail on the host.

## F2. Credential sensitivity by location/type first; content scanning is a best-effort second layer (finding 2, HIGH)

**Finding.** The content pattern `(password|passwd|pwd)\s*[=:]` missed `{"password": "Tr0ub4dor&3"}` (the closing quote sits between
key and separator) and UTF-16LE text. `settings.json` matched no path pattern, so `Read settings.json` was `within_policy` with only
`read_workdir`.

**Why a design decision and not a regex.** This is the second whack-a-mole class: content heuristics are never complete. After JSON
comes YAML (`password: >` block scalars), TOML (`password = '''...'''`), escaped keys (`"password"`), UTF-16/32 with and without
a BOM, base64, values split across lines or string concatenation, and secrets under innocent keys (`"db": "postgres://u:p@h"`). A
pattern list can only grow, and every missed form is a silent allow.

**Options.**

| Option | What it closes | Cost / limit |
|---|---|---|
| (a) add a JSON-quoted-key regex | the repro | the next encoding or format; same class |
| (b) structured parsers decide (parse JSON/YAML/INI/dotenv, look for credential key names) | quoted, nested and escaped keys | still a heuristic: a secret under an innocent key name, or in a format nobody parses, is allowed |
| (c) **invert: outside a reviewed known-safe set of file TYPES, a file is credential-sensitive by type; content scanning (regexes + bounded structured parsers + token shapes) is a secondary layer that applies only to known-safe types** | every config-like or unknown file, whatever its content or encoding | nag: reading or searching config files now needs the `credentials` grant (measured below) |

**Chosen: (c).** For `read` and `search`, a resolved target is credential-sensitive when ANY of these holds:
1. an existing `path_patterns` hit (unchanged; it now also covers `pass(word|wd)` in a name);
2. **type** (new, `confinement.credentials.safe_types`): the file is NOT a known-safe type. It is known-safe only when (i) no path
   component relative to the allowed root starts with `.` (dotfiles and dot-directories are config), and (ii) its basename is in
   `safe_names` or its last extension is in `safe_extensions`. Both the exact name (ASCII-lowercased) and the NFKC-casefolded name
   must qualify, so a folded alias can only make a file sensitive, never safe. This makes every `*.json`, `*.yaml`/`*.yml`, `*.toml`,
   `*.ini`, `*.env*`, `*.cfg`, `*.conf`, `*.properties`, `*.xml`, `*.jsonl`, lock file, extension-less file and dotfile sensitive,
   along with anything else not listed;
3. **content**, for a known-safe type only (best-effort): too large to scan; any NUL byte or a UTF-16/UTF-32 BOM (an encoding the scan
   cannot read reliably fails closed rather than being decoded by guess); a token shape (`safety.token_shaped`) on the Latin-1 or the
   UTF-8 view; a `content_patterns` regex; or a structured key hit. The structured parsers are bounded by `content_scan_max_bytes`,
   by depth for JSON, and by line count:
   - JSON: the whole text parsed with `object_pairs_hook`, so duplicated keys are all seen. Nested objects and arrays are walked;
     `\uXXXX` escapes in keys are decoded by the parser. A `RecursionError` counts as a hit;
   - dotenv / INI / simple YAML / code assignments: a line scanner for `[export] KEY = value`, `key: value` and `"key": value`
     anywhere on a line, with quoted keys unescaped (JSON escapes) before matching;
   - a key is credential-like when its name tokens (split on non-alphanumerics and camelCase) contain one of
     `confinement.credentials.sensitive_keys` (policy DATA: `password`, `passwd`, `pwd`, `secret`, `token`, `api_key`, `apikey`,
     `private_key`, `credential`, `auth`, `bearer`, ...) as a contiguous token sequence, compared case-insensitively. The value must
     be non-empty. `auth` therefore matches `auth_token` and `basic-auth`, but not `author`.
4. a regular file with more than one link (unchanged, B0D D2).

`write` keeps the path rule only (`path_patterns`), as before. Writing a config file does not disclose a secret the agent does not
already hold, and the type rule on writes would make every `package.json` edit a stop-list hit. Limit: an `Edit` tool that echoes
surrounding file content discloses some of it. Claude Code requires a prior `Read`, which is gated. That requirement is UNVERIFIED
as an invariant (AUT-06).

**Residual risk (stated, tested as NOT caught).** In a known-safe type (source code, docs) the second layer misses at least:
base64- or otherwise-encoded secrets, a secret under an innocent key (`db = "hunter2-correct-horse"`; the URL-userinfo form `postgres://u:pw@h` is detected since B0G #5), keys built at run time
(`cfg["pass" + "word"] = ...`), values split across lines, other single-byte encodings of non-ASCII keys, and natural-language
mentions. `tests/test_b0f_review.py::F2ResidualRisk` asserts these are NOT detected, so nobody can read the suite as a claim of
completeness. Encodings: UTF-16/32 with a BOM, and UTF-16 ASCII text without a BOM (it contains NUL bytes), fail closed. UTF-16 text
with no ASCII and no BOM, or other multi-byte encodings, are scanned only as Latin-1/UTF-8 views.

**Nag cost, measured on this repository's own tree.** `scripts/credential_nag.py` runs the production `confine()` on a `Read` of every
TRACKED regular file (`git ls-files`, 299 files at the B0F commit). It ran with this kit and with an export of `<private-sha>`:

| Rule | Files needing `credentials` for `Read` | Breakdown |
|---|---|---|
| old (0.25.4: path patterns + content regex + link count) | **7 of 299 (2.3%)** | `core/secrets.py`, `core/data/capabilities.json`, secret-scan fixtures, two tests that hold synthetic token shapes |
| new (0.25.5: type first + content layer) | **155 of 299 (51.8%)** | by TYPE 128: `.json` 84, extension-less 24 (`bin/*`), `.jsonl` 13, dotfiles 2, `.service`/`.timer` 4, `.toml` 1; by CONTENT LAYER 27: 26 `.py` + 1 `.md` |

This repository is close to a worst case. It is a security kit full of synthetic token fixtures (`"gh" + "p_..."`), token-count fields
(`token_usage`, `TOKEN_KEYS`) and schema JSON. A search whose path covers the repo root needed the `credentials` grant under both rules
(the old rule already hit `core/secrets.py`). The known-safe set was chosen from that run. It holds source and documentation extensions
and plain build/doc names (`Makefile`, `LICENSE`, `README`, `CHANGELOG`, `VERSION`). It deliberately does NOT include `json`, `yaml`,
`toml`, `jsonl`, `service` or shebang sniffing for extension-less scripts: every one of those can carry a secret, and the content scan
would then be the only defence. Lowering the 27 content-layer hits would mean ignoring `token`-named keys in code, which opens the
hole this finding is about. The set is policy data, and changing it changes the policy revision (a reviewed change). The real-repository
nag rate is B9's job (AUT-46).

## F3. Every classification-relevant context field is bound; an approval also carries its capability set (finding 3, MED)

**Finding.** `ctx.roots` changes classification (`agent_config` adds `permission_edit`) but was not in the descriptor. An approval
for `[credentials, write_workdir]` therefore still matched after the location became protected agent configuration
(`[credentials, permission_edit, write_workdir]`).

**Chosen.**
1. Descriptor v2 binds the WHOLE canonical context: `ctx = {executor, workdir, roots: {kit, workdir, log, checkpoint, agent_config}
   (realpaths, sorted, deduplicated), agent: {uid, gids sorted}}`. The context fields are enumerated in code as
   `CTX_BOUND = (executor, workdir, roots, agent)` and `CTX_UNBOUND = {}`, the explicit list of fields that do not affect classification
   (empty today). `_ctx()` refuses any other key, so a new field cannot be added silently. A test scans `autonomy_policy.py` and
   `autonomy_gate.py` for every `ctx[...]`/`ctx.get(...)` key and fails unless each one is declared in one of the two sets. Another
   test changes each bound field and asserts that the fingerprint changes.
2. **The capability set is part of the approval.** `gate()` stores `capabilities` (sorted) when it opens an escalation and when it
   consumes an approval. `decide()` honours an `answered/approve` entry, or a consumed entry's retry, only when the stored set equals
   the set computed now. Otherwise the entry is void and the action is asked again (`rule_hit`). This catches a classification change
   the descriptor cannot see, such as a link count or another file system fact that is not hashed. An entry without `capabilities`
   (pre-0.25.5) is void. Contract for B5: whatever records the human's answer must keep the `capabilities` field of the open entry.

## What only a deployment can close (BACKLOG, owner + condition)

The review loop stops being useful past this point. A pass-6 finding on a NEW surface goes into BACKLOG with an owner and a deployment
condition; it is not patched in the gate.

| Row | Item | Owner | Condition that closes it |
|---|---|---|---|
| AUT-41 | Read-only install outside every writable root, owned by a uid that is neither the agent nor (ideally) the gate | host owner | install performed; `deployment_check(ctx) == []` on the real host with the real agent uid |
| AUT-42 | Separate uid for the gate process (and the checkpoint/anchor store owned by it) | host owner | gate runs under its own uid; AUT-01/AUT-02 evidence |
| AUT-43 | Enforcement interpreter started with `-I` (or `-P` + cleared environment), install root added explicitly, no cwd on `sys.path` | kit team | B7 wires the gate into a process; a start-up test asserts `sys.flags.isolated` |
| AUT-44 | The agent identity in `ctx.agent` is supplied truthfully by the adapter (the gate cannot verify who runs the tools) | kit team | adapter integration (AUT-11) passes the executor's real uid/gids; test against a real executor |
| AUT-45 | Content scanning is best-effort (residual list in F2); the type rule is the boundary | product owner | accepted residual risk, or a secrets scanner run by a separate process |
| AUT-46 | Nag cost of the type rule in real repositories (51.8% of this tree, 2.3% before) | product owner | B9 shadow measurement reports `credentials` hits per goal; adjust `safe_types` by review |

## Failing-before evidence (`<private-sha>`, `python3 -m unittest tests.test_b0f_review`)

The final test file was run against an export of `<private-sha>`: `Ran 36 tests, FAILED (failures=148, errors=23)`, with
subtests counted. 33 of the 36 tests fail. The exact repros:
- F1 `test_f1_review_repro_install_root_module_write_is_not_allowed` -> `'allow' == 'allow'` for all 14 shadow names (`hashlib.py`,
  `unicodedata.py`, `sitecustomize.py`, `evil.pth`, `newpkg/__init__.py`, `__pycache__/*.pyc`, ...);
  `test_f1_review_repro_without_agent_identity_parks` -> `within_policy` instead of `park/gate_error`.
- F2 `test_f2_review_repro_json_password_read_needs_credentials` -> `'allow' == 'allow'`, `capabilities: ['read_workdir']` for all four
  review strings; the search and UTF-16/32 forms likewise.
- F3 `test_f3_review_repro_roots_change_voids_approval` -> both fingerprints equal (the review's observation), and the approval under
  the old roots still yielded `human_approved` with `permission_edit` added.
- Errors are the new API (`deployment_errors`, `CTX_BOUND`, `safe_types`) and `B0F-DECISIONS.md`, which did not exist yet.

Passing already (guards, not fixes): `test_f2_known_safe_types_with_clean_content_stay_within_policy`,
`test_f2_writes_keep_the_path_rule_only` and `test_f2_structured_negatives_do_not_nag`.
