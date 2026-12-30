# Deploying the autonomy gate: mandatory requirements the code cannot enforce itself

The gate (`core/autonomy_gate.py`, `core/autonomy_policy.py`) classifies and logs tool calls. It cannot protect the process it runs
in. Code that runs before the gate's first line (interpreter start-up, `sitecustomize`, `.pth` files, a module planted on the import
path) or a process of the same uid can replace the gate or its policy, and no check inside the gate can detect that afterwards
(docs/autonomy/B0F-DECISIONS.md F1). This page lists what the DEPLOYMENT must guarantee. Each item says what the code checks itself
(**checked**), what was verified by hand and where (**verified**), and what nobody has verified (**UNVERIFIED**).

**The gate refuses to decide** (park, `gate_error`) when `autonomy_policy.deployment_check(ctx)` is non-empty. Call it at adapter
start-up and show its errors; a deployment that fails it cannot be used, by design.

## D1. Read-only installation outside every writable root

- The kit installation (the directory holding `core/`, `schemas/`) must not lie inside, or contain, any root the agent can
  write (the workdir) or any root the gate writes (decision log, checkpoint store, agent configuration).
- No entry of the installation (files, directories, `__pycache__`), none of its ancestors, and no directory on the enforcement
  interpreter's `sys.path` may be writable by the agent's uid or any of its groups. Prefer a read-only mount or an owner that is
  neither the agent nor the gate.
- **Checked** by `deployment_errors` from `lstat` facts: overlap in either direction; owner == agent uid; group-writable with a group
  in `ctx.agent.gids`; other-writable; a POSIX ACL present (fail closed, mode bits cannot evaluate it); a symlink inside the
  installation; a writable ancestor (a sticky directory counts only if the agent owns it or the child); a missing `sys.path` entry
  whose nearest existing ancestor is agent-writable.
- **UNVERIFIED / not checked**: capabilities (`CAP_DAC_OVERRIDE`, `CAP_FOWNER`) or `sudo` rights held by the agent uid, which make
  every mode bit irrelevant; bind mounts, overlay or network filesystems whose effective permissions differ from `lstat`; ACLs on
  systems without `os.listxattr` (non-Linux); the interpreter binary, the standard library and site-packages beyond the directory
  level (their files are not walked).

## D2. A separate uid for the gate

- The gate process must run under a uid that is not the agent's. A process of the same uid can rewrite the gate's memory, files,
  log and checkpoint (BACKLOG AUT-01, AUT-02).
- **Checked**: the agent uid must not be 0, and the gate's effective uid must not equal `ctx.agent.uid`.
- **Checked since B0G #6**: the agent uid must have a passwd entry, and `ctx.agent.gids` must include every gid the host gives that
  uid (`pwd.getpwuid` + `os.getgrouplist`), so an adapter cannot hide a group that owns a group-writable entry.
- **UNVERIFIED**: that `ctx.agent.uid` is TRUE. The adapter supplies it, and the gate cannot observe which uid the agent's tools really
  run under (AUT-44). Supplementary groups set at process start (`setgroups` by a launcher, `newgrp`, user namespaces) are invisible
  to the host lookup.

## D3. An isolated enforcement interpreter

- Start the enforcement process with `python3 -I` (isolated mode) and put the installation on `sys.path` explicitly. Do not rely on
  the script directory or the cwd being importable.
- **Verified on a CPython 3.12 build (2026-12-08)**:
  - `python3 script.py` puts the script's directory first on `sys.path`; a `hashlib.py` there replaced the standard library module.
    `python3 -m pkg` puts the cwd first.
  - `-I`, `-P` and `PYTHONSAFEPATH=1` each removed that entry.
  - `-P` alone still honours `PYTHONPATH` (a `sitecustomize.py` in a `PYTHONPATH` directory ran under `-P`). `-I` ignores every
    `PYTHON*` variable and the user site directory. Use `-I`, or `-P` with a cleared environment.
  - `unicodedata`, `fcntl` and `errno` are built-in modules on that interpreter and cannot be shadowed by a file. Others can (`hashlib`,
    `json`).
  - `.pth` files are processed only in site directories, not in `PYTHONPATH` directories.
- **UNVERIFIED**: other versions and builds, Windows, embedded or frozen interpreters, and `pip`-generated console-script wrappers
  (they do not carry the source shebang's flags). The kit's `bin/*` scripts are NOT the enforcement process and do not run with `-I`.
  Nothing runs `decide()` from a `bin/` entry point yet (AUT-11). Whatever process B7 wires the gate into must meet D3 (AUT-43).

## D4. No workdir on any enforcement import path

- No directory the agent can write may be on the enforcement interpreter's `sys.path`: not the workdir, not the cwd (`''`), not
  `PYTHONPATH`, not a user site directory the agent owns.
- **Checked**: every `sys.path` entry of the process that calls `deployment_check` (with `''` resolved to the cwd) is outside every
  writable root and not agent-writable.
- **Defence in depth (checked)**: writes of `sitecustomize.py`, `usercustomize.py` or `*.pth` anywhere in a workdir are protected
  (`python_startup_hooks`, `permission_edit`), and the whole installation is protected data (`kit_installation`).

## D5. Checkpoint and anchor store ownership

- The external checkpoint (anchor) store must be outside the workdir and the log directory, and writable only by the gate's uid
  (B0B-DECISIONS.md D6). The decision log must be writable only by the gate's uid.
- **Checked**: `decision_log.append` refuses an anchor inside the log directory. Both roots are part of the bound context, and writes
  into them are protected (`permission_edit`).
- **UNVERIFIED**: OS-level ownership. On a host where the gate and the agent share a uid, a raw shell of that uid can rewrite log and
  checkpoint together (AUT-01). The separate-uid checkpoint helper is designed, not built (AUT-02).
- **Evidence store (H1, checked)**: the store root is the bound root `evidence` and a protected resource (`evidence_store`,
  `permission_edit`). `gate()` parks `gate_error` when the root is missing or when `ctx.agent` could replace the root, `objects/`,
  `index.jsonl` or `.lock` (same ownership/mode/ACL/ancestor rule as D1). With a separate gate uid this makes the store gate-only at
  the OS level; on a shared uid the deployment check already parks every decision (AUT-32 keeps the separate-uid writer open).
- **Evidence store path (H1b, checked):** give the store's REAL path. A path with a symlink in any component (the root or an ancestor)
  parks every decision (`gate_error`). The store does all its I/O through the real path, so the path the check walked is the path it
  uses. The store's real path is bound into every fingerprint (`roots.evidence`). A path that changes per run (a fresh temp dir) voids
  every approval and every rejection on every run, so keep it stable for a goal's lifetime. Only the exact `evidence_store.Store` class
  is accepted (no subclass, mock or wrapper).
- **Upgrading to 0.25.14 (H1c) with existing goal logs:** nothing to do for logs written by 0.25.10, 0.25.11, 0.25.12 or 0.25.13.
  CORRECTION: the 0.25.13 note below said the same, but 0.25.13 refused (`gate_error` on every call) a 0.25.10 log citing a caller id
  that is not 16 hex, such as `ev-config-1`, or more than 64 ids. Since 0.25.14 a record without `evidence_binding` and its escalation
  line are schema-checked with the pre-H1b id rule (`^ev-[a-z0-9-]+`, no bound); bound records keep the strict rule. Pre-epoch records
  now resolve every id the store index holds (a deleted or edited blob of a 0.25.11/0.25.12 record is reported again, as 0.25.12 did);
  ids the index never held (0.25.10 pseudo ids, caller ids) are skipped. If 0.25.13 already parked such a goal, upgrading unparks it:
  nothing was written while it was refused. One case needs action: a goal whose store lost or changed a blob that a 0.25.11/0.25.12
  record cites parks `gate_error` after the upgrade until the blob is restored (run `verify(resolver=)` before upgrading to find them).
- **Upgrading to 0.25.13 (H1b) with existing goal logs:** nothing to do. Records written before the upgrade (by 0.25.10, citing the
  pseudo id `ev-<fingerprint prefix>`, or by 0.25.11/0.25.12) carry no `evidence_binding`. They are verified for chain, schema,
  sidecar and anchor only, and their ids are not resolved. Every record appended from now on carries `evidence_binding` (the store's
  index head plus the full content hash of each cited id) and must resolve, and an unbound record after a bound one is an error.
  `query(resolver=)` shows a legacy pseudo id as `None`. As in 0.25.11, the fingerprint change voids earlier approvals and earlier
  rejections: a previously rejected action is asked again (a question, never an allow). Decision logs written by 0.25.13 cannot be
  appended to by 0.25.12 or earlier, because their schema has no `evidence_binding` (no downgrade path).

## D6. The gate's own inputs

- `core/data/capabilities.json` and `schemas/` are read from the installation (D1). A registry passed in from elsewhere must come from an
  equally protected location. Any registry edit changes the policy revision and voids every approval, but it cannot stop a writer who
  owns the file.
- Persisted gate state (`state=PERSISTED`, B5-DECISIONS.md) is the decision log. The log and checkpoint directories must be writable
  only by the gate's uid and given by their real path; the gate refuses them (`gate_error`) when the agent identity could replace
  them. `answer()` does not authenticate its caller, so run nothing under the gate's uid that the agent can steer.
- **Per-repository safe types** (B0G #1 c, B0H #4): `credential-safe-types.json` at the top of an `agent_config` root. That root must be
  writable only by a human, because the gate already treats every write under it as `permission_edit`. The gate now checks this: a
  file that the agent uid could rewrite or swap (the file, its root or an ancestor writable by the agent, host gids included) parks
  every decision (`gate_error`), as does a malformed, symlinked or hard-linked file. A root that lies inside the workdir or another
  read/write root (for example `<workdir>/.claude`) is NOT a policy source: its file is repository content (git, a pull request) and
  is ignored. Put the reviewed file in an `agent_config` root outside every workdir.
- **Search executor** (B0G #1 b, B0H #3, AUT-50): it runs the search tool on `autonomy_policy.search_file_list(decision, ...)` and reads
  no file `autonomy_policy.search_admits` refuses. It must not translate `decision["excludes"]` into tool globs. UNVERIFIED: no
  executor exists yet (AUT-11).

## D7. Start gated Claude Code runs through the launcher

- Start every gated run with `bin/kit-gated-run` (0.25.29, docs/autonomy/LAUNCHER.md). It refuses to start when a plugin or mod
  could override the hook or the hook would not run (AUT-82 launch contract). It needs the kit installation, the CLI, the
  interpreter and the hook program outside the workdir, and it refuses otherwise. That they are also unwritable by the agent
  is D1/D2, which it does not check.
- It does not make the gate's decisions (the hook it is given does; AUT-11) and does not protect against a same-uid agent.
  The hook wrapper starts with `python -I`. That is not AUT-43, which is about the gate's own enforcement process.

## What a passing `deployment_check` does NOT mean

It means the facts the gate can observe from its own process are acceptable. It does not prove the agent identity is true (D2), that
the agent holds no capability or `sudo` right (D1), that the interpreter started in isolated mode (D3), or that the files a tool
touches at execution time are the ones the gate checked (AUT-05, executor contract). These belong to the host owner and the adapter;
each has a BACKLOG row with its owner and closing condition (AUT-41..AUT-47, AUT-50).
