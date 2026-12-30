"""Autonomy layer B1: capability registry + stop-list as DATA (core/data/capabilities.json) and a pure classifier.

classify(tool_call, registry) -> frozenset of capability ids. A tool name is resolved through `aliases` to a tool class; the class lists its
capabilities, and `arg_rules` add capabilities when an argument matches a regex (e.g. a write into `policy/` adds permission_edit). A class
marked `unbounded` (raw shell, raw network) holds EVERY capability. An unknown tool yields {NO_CAPABILITY}. Matching is deterministic: no
model judges what a call "means". The stop-list is the set of capabilities with a non-null deny_class; rule_id = "deny." + capability id.

classify() stays pure and LEXICAL (docs/autonomy/BOUNDED-SHELL.md). The filesystem part lives in confine(call, reg, ctx): every path
argument is resolved (realpath, so symlinks count) against the TRUSTED execution context ctx = {executor, workdir, roots} supplied by the
adapter, then checked against the registry's `confinement` data: read/write roots, write-protected resources (the kit's enforcement
code, schemas and policy, the decision log, the checkpoint store, agent hook config, workdir policy files) and credentials by resolved
path AND by content. A search authorizes every file under its path. analyze() = classify + confine + the execution descriptor whose
sha256 is the action fingerprint (docs/autonomy/B0B-DECISIONS.md D4, D7).

Raw shell (docs/autonomy/B0D-DECISIONS.md D0): a command is approval-bindable ONLY when match_profile() accounts for every word with an
executable profile declared as DATA (registry key `exec_profiles`); there is no generic argv parsing. Matching never lowers capabilities
(`shell` stays `unbounded`); it only decides whether an approval can be bound and what is bound. Only PURE_READERS may have a profile
(docs/autonomy/B0E-DECISIONS.md E0): no approvable raw command executes code from the workdir; running tests is B13 (needs a sandbox).

B0F (docs/autonomy/B0F-DECISIONS.md): deployment_errors() is the PURE start-up check the gate runs before any classification (the
installation must lie outside every writable root and must not be writable by the agent uid; F1); credentials are sensitive by file
TYPE first, content scanning is a best-effort second layer (F2); the whole canonical context is bound into the descriptor (F3)."""
import codecs
import errno
import fcntl
import functools
import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import sys
import time
import unicodedata

from core import autonomy_codes as codes, gitdir, schema_check, safety

KIT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGISTRY_PATH = os.path.join(KIT_ROOT, "core", "data", "capabilities.json")
OPS = ("read", "list", "search", "write")
ROOT_NAMES = ("kit", "workdir", "log", "checkpoint", "agent_config", "evidence")   # evidence: the store root (H1-DECISIONS.md D4)
_TOOL_KEYS = {"capabilities", "arg_rules", "unbounded", "arg_keys", "confine", "operand_rules", "argv_rules", "url_rules"}
URL_SCHEMES = ("http", "https")      # D-161: the only schemes a `url_rules` entry may let through; anything else is refused
URL_MAX = 8192
ACTION_TEXT_MAX = 4 * safety.MAX_REDACT_INPUT * 16   # the redactor's own ceiling: longer strings cannot be redacted safely
SHELL_WORDS_MAX = 64
_BINDABLE_SHELL = re.compile(r"[A-Za-z0-9_./:+=\- ]+\Z")   # no quotes, operators, expansions, globs or control chars (B0C E2)
_GLOB_META = re.compile(r"[*?\[\]{}]")
# Glob tool patterns only: `@`, `+`, `!` are pattern syntax only as the extglob opener `x(`; alone they are ordinary name characters
_GLOB_ANY = re.compile(r"[*?\[\]{}]|[@!+]\(")
_GLOB_WIDE = re.compile(r"[{}]|[*?@!+]\(")            # a component the gate does not model: it may match every entry
GLOB_CHECK_MAX_ENTRIES = 200000       # directories listed + directory/link entries seen by one Glob pattern check; more -> deny search_too_large
GLOB_CHECK_MAX_ALTERNATIVES = 256     # brace alternatives of one Glob pattern; more -> deny search_too_large
# bash 5.2 `compgen -b` + `compgen -k` on the reference host (B0D-DECISIONS.md, host evidence): a profile may not carry one of these names,
# because the shell runs its builtin/keyword, not the bound file
SHELL_BUILTINS = frozenset(". : [ alias bg bind break builtin caller cd command compgen complete compopt continue declare dirs disown echo "
                           "enable eval exec exit export false fc fg getopts hash help history jobs kill let local logout mapfile popd printf "
                           "pushd pwd read readarray readonly return set shift shopt source suspend test times trap true type typeset ulimit "
                           "umask unalias unset wait if then else elif fi case esac for select while until do done in function time { } ! [[ ]] "
                           "coproc".split())
FLAG_KINDS = (None, "int", "literal", "input_path")
OPERAND_KINDS = ("paths", "none")
# B0E E0 invariant: the ONLY executables a profile may name. Each reads files/directory entries and writes stdout; none loads, interprets
# or runs a file named by or found next to its arguments. Code, not data: adding a member is a reviewed code change. An interpreter,
# shell, build/test driver or program-text tool (python3, sh, awk, sed, make, git, env, xargs, find, ...) is never approvable here.
PURE_READERS = frozenset(("cat", "ls", "wc"))
_PROFILE_KEYS = {"flags", "forbidden", "operands", "verified"}
_FLAG_NAME = re.compile(r"(-[A-Za-z0-9]|--[a-z0-9][a-z0-9-]*)\Z")
_PROFILE_NAME = re.compile(r"[a-z][a-z0-9_+-]*[0-9a-z]\Z|[a-z]\Z")
_VALUE = {"int": re.compile(r"[0-9]{1,9}\Z"), "literal": re.compile(r"[A-Za-z0-9_.:]{1,200}\Z"),
          "input_path": re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_./:+=-]{0,4095}\Z"),
          "rev": re.compile(r"[A-Za-z0-9_.][A-Za-z0-9._/~^-]{0,199}\Z"),          # B13 S1: bounded_shell flag values only (BSH_FLAG_KINDS)
          # a --format value: no `%(` atom (reads arbitrary refs) and no `%G` placeholder (runs a signature verifier); the class has no parenthesis
          "git_format": re.compile(r"(?!.*%G)[%A-Za-z0-9 :._<>|-]{1,80}\Z")}
NO_CAPABILITY = "no_capability"
UNBOUNDED = "unbounded"
# B13 S1 (docs/autonomy/B13-S1-DECISIONS.md): the bounded shell's PURE parts. The tool class `bounded_shell` holds no capability by itself; it
# gets them only from an `argv_rules` match. Code, not data: the executables a rule may name per profile (adding one is a reviewed code
# change, the PURE_READERS pattern), the git read verbs, the typed value kinds, the operand kinds. `build_test` has no argv rule and stays
# refused in S1 (BSH_BUILD_TEST_ENABLED is False until the stages that add the confinement probe).
BSH_PROFILES = ("read_only", "write_worktree", "build_test")
BSH_PROFILE_CAP = {"read_only": "shell_read_only", "write_worktree": "shell_write_worktree", "build_test": "shell_build_test"}
BSH_EXECUTABLES = {"read_only": frozenset(("git", "ls", "wc", "diff")), "write_worktree": frozenset(("mkdir", "mv"))}
BSH_CONTENT_RULES = frozenset(("diff", "git-diff", "git-show"))    # rules whose output carries file content
BSH_WRITE_PROFILES = ("write_worktree",)    # S1b: every operand and the cwd of these profiles' calls go through _bsh_write_caps (git control)
BSH_GIT_VERBS = frozenset(("status", "diff", "log", "show", "ls-files", "rev-parse", "branch"))
BSH_FLAG_KINDS = FLAG_KINDS + ("rev", "git_format")
BSH_OPERAND_KINDS = ("none", "paths", "revs", "revs_then_paths", "two_paths")
BSH_BUILD_TEST_ENABLED = False
BSH_ARGV_MAX_BYTES = 4096
BSH_RULE_KEYS = {"id", "profile", "argv", "flags", "forbidden", "operands", "verified", "capabilities"}
_BSH_RULE_ID = re.compile(r"[a-z][a-z0-9-]{0,63}\Z")
_BSH_FIXED_WORD = re.compile(r"-{0,2}[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_BSH_TARGET = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
# operand alphabets: ASCII only, no shell metacharacter, no leading `-`; a `~` or `$` never starts or sits in a path (no expansion exists, so a
# literal one is still refused: nothing looks like a home directory or a variable). `/` may START a path so that an absolute path is a
# classified `write_outside_workdir` (a rule hit) rather than a silent no-match.
_BSH_PATH = re.compile(r"[A-Za-z0-9_./][A-Za-z0-9_./+=:,@%-]{0,4095}\Z")
_BSH_REV = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9._/~^-]{0,199}\Z")
_BSH_CTX_KEYS = {"tier", "fs_abi", "filter_rev", "probe_sha256", "probe_at", "ok"}
_BSH_GIT_PROBES = (".git", ".git/config", "a/.git/hooks/pre-commit", "a\\.git\\config", ".GIT/config")
# B0F F3: every field of the trusted execution context. BOUND fields are part of the descriptor (and so of every fingerprint); UNBOUND
# maps a field to the reason it cannot change classification. _ctx() refuses any other key, and tests/test_b0f_review.py fails if the
# code reads a ctx field that is in neither.
CTX_BOUND = ("executor", "workdir", "roots", "agent")
CTX_ROOTS = ("log", "checkpoint", "agent_config", "evidence")   # ctx.roots keys; [] = none (H1: evidence = the store root)
CTX_UNBOUND = {"bsh": "optional probe record {tier, fs_abi, filter_rev, probe_sha256, probe_at, ok} (B13 S1): copied into the descriptor of "
                      "bounded_shell calls ONLY, never part of canonical_ctx, so no other descriptor or fingerprint changes"}
_SAFE_TOKEN = re.compile(r"[a-z0-9]+\Z")
_SAFE_NAME = re.compile(r"[a-z0-9][a-z0-9._-]*\Z")
_KEY_TERM = re.compile(r"[a-z0-9]+(_[a-z0-9]+)*\Z")
_UNSCANNABLE_BOMS = (codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
# B0F F2 second layer: `[export] KEY = value`, `key: value`, `"key": value` anywhere on a line (dotenv, INI, simple YAML, JSON fragments,
# code assignments). Bounded: keys <= 128 chars, one line per value.
# B0G #2: the value is a BOUNDED lookahead (KV_VALUE_MAX): a key later on the line is still visited, and each match costs O(512), not
# O(rest of line). structured_hit caps the matches per line and per file (over a cap = a hit, fail closed).
KV_VALUE_MAX = 512
KEY_SCAN_MAX = 4096          # longest JSON key that is tokenised (see structured_hit)
KV_MAX_PER_LINE = 256
KV_MAX_PER_FILE = 20000
_KV = re.compile(r"""(?:^|[\s{,(\[;])(?:export[ \t]+)?("(?:[^"\\\n]|\\.){1,128}"|'(?:[^'\\\n]|\\.){1,128}'|[A-Za-z_][A-Za-z0-9_.-]{0,127})"""
                 r"""[ \t]*(?:=(?!=)|:(?!:))[ \t]*(?=([^\n]{0,%d}))""" % KV_VALUE_MAX, re.M)
# B0G #2: wall-clock budget of one confine() call; exceeded -> ValueError -> the gate parks gate_error
CONFINE_BUDGET_S = 20.0
# a path argument, cwd or glob pattern longer than this is refused before any check reads it (gate_error): the path checks are linear,
# this bounds what they are linear in
PATH_ARG_MAX = 65536
# B0G #1 c): per-repository extension of safe_types, read from the top of every agent_config root (a protected location)
LOCAL_SAFE_MAX_BYTES = 1 << 20
_LOCAL_PREFIX = re.compile(r"([A-Za-z0-9_][A-Za-z0-9_.-]*/)*\Z")
_KEY_TOKENS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_KEY_SEPARATORS = re.compile(r"[^A-Za-z0-9]+")


def registry_errors(reg):
    errs = schema_check.validate(reg, schema_check.load_autonomy("capabilities.schema.json"))
    if errs:
        return errs
    ids = [c["id"] for c in reg["capabilities"]]
    if len(ids) != len(set(ids)):
        errs.append("capabilities: duplicate id")
    if NO_CAPABILITY in ids:
        errs.append("capabilities: the id no_capability is reserved")
    for c in reg["capabilities"]:
        if c["deny_class"] is not None and c["deny_class"] not in codes.RULE_CLASSES:
            errs.append("capabilities: deny_class %s is not a stop-list class" % safety.frag(c["deny_class"]))
        if (not c["reversible"] or c["outward"]) and c["deny_class"] is None:
            errs.append("capabilities: an irreversible or outward capability needs a deny_class")
    missing = set(codes.RULE_CLASSES) - {c["deny_class"] for c in reg["capabilities"]}
    if missing:
        errs.append("capabilities: %d stop-list class(es) have no capability" % len(missing))
    cu = next((c for c in reg["capabilities"] if c["id"] == UNBOUNDED), None)
    if cu is None or cu["deny_class"] is None:
        errs.append("capabilities: an `unbounded` capability with a deny_class is required")
    known = set(ids)
    for name, t in reg["tools"].items():
        if not (isinstance(name, str) and re.match(r"^[a-z][a-z0-9_]*\Z", name) and isinstance(t, dict)):
            errs.append("tools: bad tool class entry")
            continue
        if set(t) - _TOOL_KEYS or not isinstance(t.get("capabilities"), list):
            errs.append("tools: entry needs a capabilities list and nothing but capabilities/arg_rules/unbounded/arg_keys/confine")
            continue
        if "arg_keys" in t and not (isinstance(t["arg_keys"], list) and all(isinstance(k, str) and k for k in t["arg_keys"])):
            errs.append("tools: arg_keys must be a list of argument names")
        cf = t.get("confine")
        if cf is not None and not (isinstance(cf, dict) and set(cf) == {"op", "args"} and cf["op"] in OPS and isinstance(cf["args"], list)
                                   and cf["args"] and all(isinstance(a, str) for a in cf["args"])
                                   and set(cf["args"]) <= set(t.get("arg_keys", cf["args"]))):
            errs.append("tools: bad confine entry")
        if not isinstance(t.get("unbounded", False), bool) or not set(t["capabilities"]) <= known:
            errs.append("tools: unknown capability or non-boolean unbounded")
        if name == "bounded_shell" or "argv_rules" in t or "operand_rules" in t:
            errs += _bsh_errors(name, t, reg, known)
        if "url_rules" in t:
            errs += _url_rules_errors(t["url_rules"], known)
        for r in t.get("arg_rules", []) if isinstance(t.get("arg_rules", []), list) else [None]:
            if not (isinstance(r, dict) and set(r) == {"args", "pattern", "capabilities"} and isinstance(r["args"], list) and r["args"]
                    and all(isinstance(a, str) for a in r["args"]) and isinstance(r["capabilities"], list) and set(r["capabilities"]) <= known
                    and isinstance(r["pattern"], str)):
                errs.append("tools: bad arg_rule")
                continue
            try:
                re.compile(r["pattern"])
            except re.error:
                errs.append("tools: arg_rule pattern does not compile")
    for a, cls in reg["aliases"].items():
        if not (isinstance(a, str) and a and isinstance(cls, str) and cls in reg["tools"]):
            errs.append("aliases: alias must name a known tool class")
    if "bounded_shell" in reg["tools"]:
        errs += _bsh_write_errors(reg["tools"].get("write"))
    errs += _confinement_errors(reg.get("confinement"), known)
    if "exec_profiles" in reg:
        errs += _profile_errors(reg["exec_profiles"])
    if "git_config_allowlist" in reg:
        errs += gitdir.allowlist_errors(reg["git_config_allowlist"])      # S1c3 (GITDIR-DECISIONS.md "S1c3")
    return errs


def _profile_errors(ep):
    """Executable profiles (B0D-DECISIONS.md D0, B0E-DECISIONS.md E0). Absent key = no profiles = every raw shell command is unbindable.
    A profile may only name a member of PURE_READERS."""
    if not (isinstance(ep, dict) and set(ep) - {"_comment"} == {"search_dirs", "profiles"} and isinstance(ep["profiles"], dict)):
        return ["exec_profiles: needs exactly search_dirs and profiles"]
    errs = []
    sd = ep["search_dirs"]
    if not (isinstance(sd, list) and sd and all(isinstance(d, str) and os.path.isabs(d) and "\0" not in d for d in sd)):
        errs.append("exec_profiles: search_dirs must be a non-empty list of absolute directories")
    for name, p in ep["profiles"].items():
        if not (isinstance(name, str) and _PROFILE_NAME.match(name)) or name in SHELL_BUILTINS:
            errs.append("exec_profiles: a profile name must be a plain executable name, not a path or a shell builtin/keyword")
            continue
        if name not in PURE_READERS:
            errs.append("exec_profiles: only a pure reader (%s) may have a profile; code-running executables are B13" % "/".join(sorted(PURE_READERS)))
            continue
        if not (isinstance(p, dict) and set(p) == _PROFILE_KEYS):
            errs.append("exec_profiles: profile needs exactly %s" % "/".join(sorted(_PROFILE_KEYS)))
            continue
        fl, fb = p["flags"], p["forbidden"]
        if not (isinstance(fl, dict) and all(isinstance(k, str) and _FLAG_NAME.match(k) and v in FLAG_KINDS for k, v in fl.items())):
            errs.append("exec_profiles: flags maps a flag (-x or --long) to one of %s" % (FLAG_KINDS,))
            continue
        if not (isinstance(fb, dict) and all(isinstance(k, str) and _FLAG_NAME.match(k) and isinstance(v, str) and v for k, v in fb.items())):
            errs.append("exec_profiles: forbidden maps a flag to its reason")
        elif set(fl) & set(fb):
            errs.append("exec_profiles: a flag is both allowed and forbidden")
        if p["operands"] not in OPERAND_KINDS or not isinstance(p["verified"], str):
            errs.append("exec_profiles: bad operands/verified")
    return errs


def _bsh_flag_errors(p, label):
    """flags/forbidden of one argv rule: the exec_profiles format with BSH_FLAG_KINDS (two typed kinds more, no free-form value)."""
    fl, fb = p["flags"], p["forbidden"]
    if not (isinstance(fl, dict) and all(isinstance(k, str) and _FLAG_NAME.match(k) and (v is None or (isinstance(v, str) and v in BSH_FLAG_KINDS))
                                         for k, v in fl.items())):
        return ["tools: %s flags maps a flag (-x or --long) to one of %s" % (label, (BSH_FLAG_KINDS,))]
    if not (isinstance(fb, dict) and all(isinstance(k, str) and _FLAG_NAME.match(k) and isinstance(v, str) and v for k, v in fb.items())):
        return ["tools: %s forbidden maps a flag to its reason" % label]
    return ["tools: %s: a flag is both allowed and forbidden" % label] if set(fl) & set(fb) else []


def _bsh_errors(name, t, reg, known):
    """The `bounded_shell` tool class (B13 S1): operand_rules + argv_rules. Invariants: only that class carries them; it holds no capability
    itself; every rule's capability is the profile's own capability and has no deny_class; the executable is a member of the code set
    BSH_EXECUTABLES for its profile; a git rule names a read verb from BSH_GIT_VERBS before any flag; no rule's fixed argv is a prefix of
    another's (so a call selects at most one rule); `build_test` has exactly one fixed rule and NO argv (its argv comes from a human file)."""
    if name != "bounded_shell":
        return ["tools: only the bounded_shell class may carry argv_rules/operand_rules"]
    if not (set(t) == {"capabilities", "arg_keys", "operand_rules", "argv_rules"} and t["capabilities"] == []
            and t["arg_keys"] == ["profile", "argv", "cwd", "target"]):
        return ["tools: bounded_shell needs exactly capabilities [], arg_keys [profile, argv, cwd, target], operand_rules and argv_rules"]
    errs, caps = [], {c["id"]: c for c in reg["capabilities"]}
    ors = t["operand_rules"]
    if not isinstance(ors, list):
        errs.append("tools: operand_rules must be a list")
    for o in ors if isinstance(ors, list) else ():
        if not (isinstance(o, dict) and set(o) == {"pattern", "capabilities"} and isinstance(o["pattern"], str) and isinstance(o["capabilities"], list)
                and o["capabilities"] and all(isinstance(c, str) and c in known for c in o["capabilities"])):
            errs.append("tools: bad operand_rule")
            continue
        try:
            re.compile(o["pattern"])
        except re.error:
            errs.append("tools: operand_rule pattern does not compile")
    rules = t["argv_rules"]
    if not isinstance(rules, list):
        return errs + ["tools: argv_rules must be a list"]
    ids, fixed, n_bt = set(), [], 0
    for r in rules:
        if not (isinstance(r, dict) and isinstance(r.get("id"), str) and _BSH_RULE_ID.match(r["id"])):
            errs.append("tools: bad argv_rule id")
            continue
        label = "argv_rule %s" % r["id"]
        if r["id"] in ids:
            errs.append("tools: duplicate %s" % label)
        ids.add(r["id"])
        prof = r.get("profile")
        if prof not in BSH_PROFILES:
            errs.append("tools: %s: profile must be one of %s" % (label, BSH_PROFILES))
            continue
        want = [BSH_PROFILE_CAP[prof]]
        if not (isinstance(r.get("capabilities"), list) and r["capabilities"] == want and want[0] in caps and caps[want[0]]["deny_class"] is None):
            errs.append("tools: %s: capabilities must be exactly %s, which has no deny_class" % (label, want))
        if prof == "build_test":
            n_bt += 1
            if set(r) != {"id", "profile", "capabilities"}:
                errs.append("tools: %s: build_test has no argv, flags or operands (its argv comes from a human-edited file)" % label)
            continue
        if set(r) != BSH_RULE_KEYS:
            errs.append("tools: %s needs exactly %s" % (label, "/".join(sorted(BSH_RULE_KEYS))))
            continue
        av = r["argv"]
        if not (isinstance(av, list) and av and all(isinstance(w, str) for w in av) and av[0] in BSH_EXECUTABLES[prof]):
            errs.append("tools: %s: argv[0] must be a member of BSH_EXECUTABLES[%s] (%s)" % (label, prof, "/".join(sorted(BSH_EXECUTABLES[prof]))))
            continue
        if not all(_BSH_FIXED_WORD.match(w) for w in av[1:]):
            errs.append("tools: %s: fixed argv words must be plain words or flags" % label)
            continue
        if av[0] == "git":
            if len(av) < 2 or av[1] not in BSH_GIT_VERBS:
                errs.append("tools: %s: a git rule names a read verb of BSH_GIT_VERBS right after git" % label)
                continue
            if av[1] == "branch" and not (av == ["git", "branch", "--show-current"] and r["flags"] == {} and r["operands"] == "none"):
                errs.append("tools: %s: git branch is only `git branch --show-current` with no flag and no operand" % label)
                continue
        elif not all(w.startswith("-") for w in av[1:]):
            errs.append("tools: %s: fixed words after the executable must be flags" % label)
            continue
        errs += _bsh_flag_errors(r, label)
        if r["operands"] not in BSH_OPERAND_KINDS or not (isinstance(r["verified"], str) and r["verified"]):
            errs.append("tools: %s: bad operands/verified" % label)
        fixed.append((prof, tuple(av)))
    if n_bt > 1:
        errs.append("tools: at most one build_test rule")
    for i, (pa, a) in enumerate(fixed):
        for j, (pb, b) in enumerate(fixed):
            if i != j and pa == pb and b[:len(a)] == a:   # trunc-ok: prefix comparison of two fixed argv lists, nothing is dropped from a value
                errs.append("tools: an argv_rule's fixed argv is a prefix of (or equal to) another's")
    return errs


def _bsh_write_errors(w):
    """With the bounded shell present the `write` class must refuse a `.git` path component (the agent could plant git config, hooks or
    attributes through Write): some arg_rule must match each probe spelling and carry `permission_edit`."""
    rules = w.get("arg_rules", []) if isinstance(w, dict) else []
    rules = [r for r in rules if isinstance(r, dict) and isinstance(r.get("pattern"), str) and isinstance(r.get("capabilities"), list)]
    for probe in _BSH_GIT_PROBES:
        try:
            hit = any(re.search(r["pattern"], probe) and "permission_edit" in r["capabilities"] for r in rules)
        except re.error:
            hit = False
        if not hit:
            return ["tools: with bounded_shell present, write needs an arg_rule that gives permission_edit to a .git path component"]
    return []


def _url_rules_errors(u, known):
    """D-161: {args, schemes, refused_names, capabilities}. `schemes` may only name http/https; `capabilities` (added when a URL argument is
    missing, not a public http(s) address, or not readable unambiguously) must be non-empty and known; each refused name is a lower-case
    dotted DNS name (matched as the name itself and as any name ending in `.` + it)."""
    if not (isinstance(u, dict) and set(u) == {"args", "schemes", "refused_names", "capabilities"}):
        return ["tools: url_rules needs exactly args, schemes, refused_names and capabilities"]
    ok = (isinstance(u["args"], list) and u["args"] and all(isinstance(a, str) and a for a in u["args"])
          and isinstance(u["schemes"], list) and u["schemes"] and all(x in URL_SCHEMES for x in u["schemes"])
          and isinstance(u["refused_names"], list) and all(isinstance(n, str) and _URL_NAME.match(n) for n in u["refused_names"])
          and isinstance(u["capabilities"], list) and u["capabilities"] and set(u["capabilities"]) <= known)
    return [] if ok else ["tools: bad url_rules entry"]


def _component(x):
    """One path component: a non-empty string without `/` or NUL that is not `.` or `..`."""
    return isinstance(x, str) and x not in ("", ".", "..") and "/" not in x and "\0" not in x and len(x) <= 255


def _harness_links_errors(h):
    """D-156 follow-up: the names the link-target check looks at. Every list must be non-empty: an empty or missing key would mean
    "check nothing", so it is a registry error (the registry does not load)."""
    if not (isinstance(h, dict) and set(h) - {"_comment"} == {"base_entries", "config_dir", "config_subdirs", "entry_dirs"}
            and isinstance(h.get("_comment", ""), str)):
        return ["confinement: harness_links needs base_entries, config_dir, config_subdirs and entry_dirs"]
    if not (all(isinstance(h[k], list) and h[k] and all(_component(x) for x in h[k]) for k in ("base_entries", "config_subdirs", "entry_dirs"))
            and _component(h["config_dir"])):
        return ["confinement: harness_links entries must be non-empty lists of single path components"]
    return []


def _confinement_errors(c, known):
    errs = []
    keys = {"roots", "outside_capability", "protected_capability", "credentials_capability", "protected", "harness_links", "credentials"}
    if not (isinstance(c, dict) and set(c) == keys):
        return ["confinement: block missing or with unexpected keys"]
    roots, out = c["roots"], c["outside_capability"]
    if not (isinstance(roots, dict) and set(roots) == {"read", "write"}
            and all(isinstance(v, list) and v and set(v) <= set(ROOT_NAMES) for v in roots.values())):
        errs.append("confinement: roots needs non-empty read/write lists of root names")
    if not (isinstance(out, dict) and set(out) == set(OPS) and set(out.values()) <= known):
        errs.append("confinement: outside_capability needs a known capability for every op")
    if c["protected_capability"] not in known or c["credentials_capability"] not in known:
        errs.append("confinement: protected/credentials capability unknown")
    for e in c["protected"] if isinstance(c["protected"], list) else [None]:
        if not (isinstance(e, dict) and set(e) == {"id", "root", "match"} and e["root"] in ROOT_NAMES and isinstance(e["match"], str)):
            errs.append("confinement: bad protected entry")
            continue
        try:
            re.compile(e["match"])
        except re.error:
            errs.append("confinement: protected pattern does not compile")
    errs.extend(_harness_links_errors(c["harness_links"]))
    cr = c["credentials"]
    if not (isinstance(cr, dict) and set(cr) == {"path_patterns", "content_patterns", "content_scan_max_bytes", "search_max_files",
                                                 "safe_types", "sensitive_keys", "name_rule_extensions", "kv_code_extensions",
                                                 "local_safe_types"}
            and all(isinstance(cr[k], list) and all(isinstance(x, str) for x in cr[k]) for k in ("path_patterns", "content_patterns"))
            and all(isinstance(cr[k], int) and not isinstance(cr[k], bool) and cr[k] > 0 for k in ("content_scan_max_bytes", "search_max_files"))):
        return errs + ["confinement: bad credentials block"]
    for x in cr["path_patterns"] + cr["content_patterns"]:
        try:
            re.compile(x)
        except re.error:
            errs.append("confinement: credentials pattern does not compile")
    st = cr["safe_types"]
    if not (isinstance(st, dict) and set(st) == {"safe_extensions", "safe_names"}
            and isinstance(st["safe_extensions"], list) and all(isinstance(x, str) and _SAFE_TOKEN.match(x) for x in st["safe_extensions"])
            and isinstance(st["safe_names"], list) and all(isinstance(x, str) and _SAFE_NAME.match(x) for x in st["safe_names"])):
        errs.append("confinement: safe_types needs safe_extensions (lowercase, no dot) and safe_names (lowercase basenames)")
    ks = cr["sensitive_keys"]
    if not (isinstance(ks, list) and ks and all(isinstance(k, str) and _KEY_TERM.match(k) for k in ks)):
        errs.append("confinement: sensitive_keys needs a non-empty list of lowercase key terms (words joined by _)")
    for k in ("name_rule_extensions", "kv_code_extensions"):
        if not (isinstance(cr[k], list) and all(isinstance(x, str) and _SAFE_TOKEN.match(x) for x in cr[k])):
            errs.append("confinement: %s needs a list of lowercase extensions (no dot)" % k)
    st_ext = st.get("safe_extensions") if isinstance(st, dict) else None
    if isinstance(cr["kv_code_extensions"], list) and isinstance(st_ext, list) and not set(cr["kv_code_extensions"]) <= set(st_ext):
        errs.append("confinement: kv_code_extensions must be safe_extensions (B0H #7: the narrowed rule applies to safe code types only)")
    ls = cr["local_safe_types"]
    if not (isinstance(ls, dict) and set(ls) == {"file", "forbidden_extensions", "forbidden_repo_wide", "allowed_extensions",
                                                 "allowed_bare_names"}
            and isinstance(ls["file"], str) and _SAFE_NAME.match(ls["file"])
            and all(isinstance(ls[k], list) and all(isinstance(x, str) and _SAFE_TOKEN.match(x) for x in ls[k])
                    for k in ("forbidden_extensions", "forbidden_repo_wide", "allowed_extensions"))
            and isinstance(ls["allowed_bare_names"], list) and all(isinstance(x, str) and _SAFE_NAME.match(x) for x in ls["allowed_bare_names"])):
        errs.append("confinement: local_safe_types needs file (a basename), forbidden_extensions/forbidden_repo_wide/allowed_extensions "
                    "lists and allowed_bare_names")
        return errs
    pats = cr["path_patterns"]
    if isinstance(st_ext, list) and set(st_ext) & set(ls["forbidden_extensions"]):
        errs.append("confinement: safe_extensions names a forbidden extension")   # B0H #6/#9: keeps the per-rule check redundant
    for x in ls["allowed_extensions"]:                  # B0H #6: the allowlist can never name a credential kind
        if x in ls["forbidden_extensions"] or any(re.search(p, "x." + x) or re.search(p, x) for p in pats):
            errs.append("confinement: allowed_extensions names a forbidden or credential extension (%s)" % safety.frag(x))
    for n in ls["allowed_bare_names"]:
        ext = n.rsplit(".", 1)[1] if "." in n else None
        if (ext is not None and ext in ls["forbidden_extensions"]) or any(re.search(p, n) for p in pats):
            errs.append("confinement: allowed_bare_names names a credential file (%s)" % safety.frag(n))
    return errs


def canonical(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def revision(reg):
    """Policy revision = sha256 of the canonical registry. Part of every fingerprint: any registry edit invalidates every approval."""
    return hashlib.sha256(canonical(reg).encode()).hexdigest()


def load_registry(path=REGISTRY_PATH):
    with open(path) as f:
        reg = json.load(f)
    errs = registry_errors(reg)
    if errs:
        raise ValueError("invalid capability registry: %d error(s)" % len(errs))
    return reg


def git_allowlist(reg):
    """S1c3: the registry's exact-value allowlist for code-bearing git config (`git_config_allowlist`, validated by registry_errors)
    -> frozenset of (section, subsection, key, value) for gitdir.control_reason / dir_mutation_reason. Absent -> empty (strict)."""
    return gitdir.compile_allowlist(reg.get("git_config_allowlist", []))


def capability(reg, cap_id):
    return next((c for c in reg["capabilities"] if c["id"] == cap_id), None)


def _parts(call, reg):
    if not isinstance(call, dict) or not isinstance(call.get("tool"), str) or not isinstance(call.get("args", {}), dict):
        raise ValueError("tool call needs a string `tool` and an object `args`")
    return reg["aliases"].get(call["tool"], call["tool"]), call.get("args", {})


def classify(call, reg):
    """Pure: tool call {tool, args} -> frozenset of capability ids. Raises ValueError on a malformed call or a ruled argument that is not a
    string (the gate turns any exception into a park: fail closed)."""
    cls, args = _parts(call, reg)
    t = reg["tools"].get(cls)
    if t is None:
        return frozenset({NO_CAPABILITY})
    if "arg_keys" in t and set(args) - set(t["arg_keys"]):
        raise ValueError("unsupported argument for this tool class")
    if t.get("unbounded"):
        return frozenset(c["id"] for c in reg["capabilities"])
    if "argv_rules" in t:                    # B13 S1: the bounded shell's capabilities come ONLY from a rule match (never from the class)
        return _bsh_resolve(args, reg)[0]
    caps = set(t["capabilities"])
    u = t.get("url_rules")
    if u is not None:
        for a in u["args"]:
            if a in args and not isinstance(args[a], str):
                raise ValueError("a policy-checked argument must be a string")
            if not url_public(args.get(a), u["schemes"], u["refused_names"]):
                caps |= set(u["capabilities"])
    for r in t.get("arg_rules", ()):
        for a in r["args"]:
            if a in args:
                if not isinstance(args[a], str):
                    raise ValueError("a policy-checked argument must be a string")
                if re.search(r["pattern"], args[a]):
                    caps |= set(r["capabilities"])
    return frozenset(caps)


_URL_NAME = re.compile(r"(?=.{1,253}\Z)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\Z")
_URL_SHAPE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,31})://([^/?#]*)([/?#].*)?\Z", re.S)
_URL_AUTH = re.compile(r"(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9.-]{1,254})(?::([0-9]{1,5}))?\Z")
_URL_NUMERIC = re.compile(r"(0x[0-9a-f]*|[0-9]+)\Z")
_URL_DOTTED = re.compile(r"(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}\Z")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _ip_global(a):
    """True only for a globally routable unicast address; an IPv6 address carrying an IPv4 one (mapped, compatible, NAT64, 6to4, Teredo)
    is judged by that IPv4 address too."""
    if not a.is_global or a.is_multicast or a.is_private or a.is_loopback or a.is_link_local or a.is_unspecified or a.is_reserved:
        return False
    if a.version == 6:
        inner = [a.ipv4_mapped, a.sixtofour, a.teredo[1] if a.teredo else None]
        if a in _NAT64 or a.packed[:12] == bytes(12):     # NAT64 well-known prefix, IPv4-compatible  # trunc-ok: the 96-bit prefix of a 16-byte address
            inner.append(ipaddress.IPv4Address(a.packed[12:]))
        return all(_ip_global(x) for x in inner if x is not None)
    return True


def url_public(url, schemes=URL_SCHEMES, refused_names=()):
    """D-161 (RG-4): True only when `url` is a string the gate reads ONE way, as an http(s) URL whose host is a public DNS name or a
    globally routable IP literal. Pure and lexical: no DNS lookup (a public name may still resolve to an internal address), redirects
    are not seen. False (refused) for: another or no scheme; userinfo; a backslash, space or non-printable character anywhere, a non-ASCII authority; a
    percent-encoded or bracketed-but-invalid host; an empty or out-of-range port; a host urllib.parse reads differently; an IPv4 literal
    that is not canonical dotted decimal (the decimal, octal, hex and short forms inet_aton accepts are refused whatever they name); a
    non-global address (loopback, private, link-local, unspecified, multicast, shared/CGNAT, reserved, documentation, IPv4 embedded in
    IPv6); a single-label name; a name in `refused_names` or under one."""
    from urllib.parse import urlsplit
    if not (isinstance(url, str) and 0 < len(url) <= URL_MAX) or any(ch.isspace() or not ch.isprintable() for ch in url) or "\\" in url:
        return False
    m = _URL_SHAPE.match(url)
    if not m or m.group(1).lower() not in schemes:
        return False
    a = _URL_AUTH.match(m.group(2))
    if not a:
        return False                                        # userinfo (`@`), `%`, `_` or any other character in the authority
    host, port = a.group(1).lower(), a.group(2)
    port = None if port is None else safety.parse_int(port, "port")
    if port is not None and not 0 < port <= 65535:
        return False
    try:
        sp = urlsplit(url)
        if (sp.scheme.lower() != m.group(1).lower() or sp.netloc != m.group(2) or (sp.hostname or "") != host.strip("[]")
                or sp.port != port or sp.username is not None or sp.password is not None):
            return False
    except ValueError:
        return False
    if host.startswith("["):
        try:
            return _ip_global(ipaddress.IPv6Address(host[1:-1]))
        except ValueError:
            return False
    name = host[:-1] if host.endswith(".") else host
    if not _URL_NAME.match(name):
        return False
    try:
        socket.inet_aton(name)
        numeric = True
    except OSError:
        numeric = False
    if numeric or _URL_NUMERIC.match(name.rsplit(".", 1)[-1]):
        return bool(_URL_DOTTED.match(name)) and _ip_global(ipaddress.IPv4Address(name))
    if "." not in name or any(name == n or name.endswith("." + n) for n in refused_names):
        return False
    return True


def caps_of_tools(names, reg):
    """Capability set a role holding these tool classes could exercise (arguments unknown, so arg rules count as possible)."""
    out = set()
    for n in names:
        cls = reg["aliases"].get(n, n)
        t = reg["tools"].get(cls)
        if t is None:
            out.add(NO_CAPABILITY)
        elif t.get("unbounded"):
            out |= {c["id"] for c in reg["capabilities"]}
        else:
            out |= set(t["capabilities"]) | {c for r in t.get("arg_rules", ()) for c in r["capabilities"]}
            out |= set((t.get("url_rules") or {}).get("capabilities", ()))
            out |= ({c for r in t["argv_rules"] for c in r["capabilities"]} | {c for o in t["operand_rules"] for c in o["capabilities"]}
                    if "argv_rules" in t else set())     # B13 S1: a role holding the bounded shell could exercise any rule and any operand rule
            if t.get("confine"):
                op, c = t["confine"]["op"], reg["confinement"]
                out.add(c["outside_capability"][op])
                out |= {c["credentials_capability"]} if op in ("read", "search", "write") else set()
                out |= {c["protected_capability"]} if op == "write" else set()
    return frozenset(out)


# ------------------------------------------------------------------ confinement on resolved targets (filesystem; not pure)
def _abs_list(v):
    vs = v if isinstance(v, list) else [v]
    if not all(isinstance(x, str) and os.path.isabs(x) and "\0" not in x for x in vs):
        raise ValueError("a root must be an absolute path")
    return [os.path.realpath(x) for x in vs]


def _agent(a):
    """-> (uid, sorted gids) or None when the identity is missing or malformed."""
    def uint(x):
        return isinstance(x, int) and not isinstance(x, bool) and x >= 0
    if not (isinstance(a, dict) and set(a) == {"uid", "gids"} and uint(a["uid"]) and isinstance(a["gids"], list)
            and all(uint(g) for g in a["gids"])):
        return None
    return a["uid"], sorted(set(a["gids"]))


def _ctx(ctx):
    """Validate the trusted context's shape: exactly the declared fields (B0F F3), a non-empty executor, a well-formed agent identity."""
    if not (isinstance(ctx, dict) and isinstance(ctx.get("executor"), str) and ctx["executor"] and isinstance(ctx.get("roots"), dict)):
        raise ValueError("a trusted execution context {executor, workdir, roots, agent} is required")
    extra = set(ctx) - set(CTX_BOUND) - set(CTX_UNBOUND)
    if extra or not set(CTX_BOUND) <= set(ctx):
        raise ValueError("ctx needs exactly the declared fields (autonomy_policy.CTX_BOUND / CTX_UNBOUND)")
    if _agent(ctx["agent"]) is None:
        raise ValueError("ctx.agent must be {uid, gids} of the identity the agent's tools run under")
    if "bsh" in ctx and not _bsh_ctx_ok(ctx["bsh"]):
        raise ValueError("ctx.bsh must be {tier L|B, fs_abi, filter_rev, probe_sha256, probe_at, ok} when present")
    return ctx


def _roots(ctx):
    """Trusted context -> {root name: [realpaths]}. Every root name must be present (an empty list is an explicit 'none')."""
    _ctx(ctx)
    r = ctx["roots"]
    if set(r) != set(CTX_ROOTS):
        raise ValueError("ctx.roots needs exactly log, checkpoint, agent_config and evidence")
    out = {k: _abs_list(v) for k, v in r.items()}
    out["workdir"] = _abs_list(ctx.get("workdir"))
    out["kit"] = [os.path.realpath(KIT_ROOT)]
    return out


def _within(p, root):
    return p == root or p.startswith(root.rstrip(os.sep) + os.sep)


def canonical_ctx(ctx):
    """The bound part of the context (B0F F3): executor, every root as sorted unique realpaths (the installation root included) and
    the agent identity. Order and duplicates do not matter; every value that can change classification does."""
    roots = _roots(ctx)
    uid, gids = _agent(ctx["agent"])
    return {"executor": ctx["executor"], "roots": {k: sorted(set(v)) for k, v in sorted(roots.items())},
            "agent": {"uid": uid, "gids": gids}}


# ------------------------------------------------------------------ deployment check (B0F F1): pure over facts, fail closed
def _fact(p):
    """lstat facts of one path: {uid, gid, mode, acl}; None when absent. A POSIX ACL (system.posix_acl_access/_default) is reported
    as acl=True because mode bits cannot evaluate it."""
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return None
    acl = False
    lx = getattr(os, "listxattr", None)
    if lx is not None:
        try:
            acl = any(n in ("system.posix_acl_access", "system.posix_acl_default") for n in lx(p, follow_symlinks=False))
        except OSError:
            acl = False
    return {"uid": st.st_uid, "gid": st.st_gid, "mode": st.st_mode, "acl": acl}


def _chain(p):
    out = [p]
    while out[-1] != os.path.dirname(out[-1]):
        out.append(os.path.dirname(out[-1]))
    return out


def deployment_facts(install_root=KIT_ROOT, path_entries=None):
    """Collect (lstat/listxattr only) the facts deployment_errors() needs: every entry of the installation except `.git` (an
    unreadable directory is recorded as a missing fact), the installation root's ancestors, and every sys.path entry of THIS process
    with its ancestors ('' = the cwd)."""
    root = os.path.realpath(install_root)
    inst = {root: _fact(root)}

    def onerror(e):
        inst[getattr(e, "filename", None) or root] = None
    for d, dirs, files in os.walk(root, onerror=onerror):
        dirs[:] = [x for x in dirs if x != ".git"]
        for n in dirs + files:
            if n != ".git":
                inst[os.path.join(d, n)] = _fact(os.path.join(d, n))
    entries = sys.path if path_entries is None else path_entries
    sp = []
    for e in entries:
        if isinstance(e, str):
            p = os.path.realpath(e or os.getcwd())
            sp.append({q: _fact(q) for q in _chain(p)})
    return {"install": inst, "ancestors": {q: _fact(q) for q in _chain(root)[1:]}, "sys_path": sp}


_NOT_GIVEN = object()


def _writable_fact(f, uid, gids):
    """The deployment check's writability rule for one lstat fact: owner, group-writable with a gid the agent holds, other-writable,
    or a POSIX ACL (mode bits cannot evaluate it)."""
    m = f["mode"]
    return f["uid"] == uid or (f["gid"] in gids and m & 0o020) or bool(m & 0o002) or bool(f.get("acl"))


def _agent_can_replace(path, uid, gids, fact=None):
    """B0H #4: True when the agent uid can write `path` or any ancestor (so it could rewrite or swap it). An ancestor in a sticky
    directory only counts when the agent owns it or the child (as deployment_errors). A missing fact counts as writable."""
    comps = _chain(path)
    facts = [fact if fact is not None else _fact(path)] + [_fact(p) for p in comps[1:]]
    for i, f in enumerate(facts):
        if f is None:
            return True
        if not _writable_fact(f, uid, gids):
            continue
        child = facts[i - 1] if i else None
        if i and f["mode"] & stat.S_ISVTX and child["uid"] != uid and f["uid"] != uid and not f.get("acl"):
            continue
        return True
    return False


def host_gids(uid):
    """B0G #6: the groups the HOST gives `uid` (passwd primary group + getgrouplist), or None when the uid has no passwd entry or the
    platform cannot say. Supplementary groups set at process start (setgroups by a launcher, newgrp, user namespaces) are invisible."""
    try:
        import pwd
        pw = pwd.getpwuid(uid)
        return set(os.getgrouplist(pw.pw_name, pw.pw_gid)) | {pw.pw_gid}
    except (ImportError, KeyError, OSError, AttributeError, OverflowError):
        return None


def deployment_errors(install_root, writable_roots, agent, gate_uid, facts, os_gids=_NOT_GIVEN):
    """PURE start-up check (B0F F1). -> list of errors; [] means the deployment facts the gate can observe are acceptable. Refuses:
    no/malformed agent identity, agent uid 0, gate uid == agent uid, the installation inside or containing a writable root, any
    installation entry, installation ancestor or sys.path directory writable by the agent (owner, group in the agent's gids,
    other-writable, or an ACL; an ancestor in a sticky directory only counts when the agent owns it or the child), a symlink inside
    the installation, a sys.path entry inside a writable root, and any missing fact. With `os_gids` (B0G #6: host_gids of the agent uid,
    supplied by deployment_check) it also refuses a uid without a passwd entry (None) and ctx gids that omit a gid the host gives the uid.
    It cannot see what it is not given: see docs/autonomy/DEPLOYMENT.md."""
    ag = _agent(agent)
    if ag is None:
        return ["agent identity missing or malformed (ctx.agent = {uid, gids})"]
    uid, gids = ag
    errs = []
    if uid == 0:
        errs.append("the agent runs as uid 0: every path is writable by it")
    if gate_uid == uid:
        errs.append("the gate runs under the agent's uid: the agent can rewrite the gate (DEPLOYMENT.md D2)")
    if os_gids is not _NOT_GIVEN:
        if os_gids is None:
            errs.append("agent uid has no passwd entry: its groups cannot be derived (ctx.agent gids are untrusted)")
        elif set(os_gids) - set(gids):
            errs.append("ctx.agent.gids omits %d gid(s) the host gives the agent uid" % len(set(os_gids) - set(gids)))
    if not (isinstance(facts, dict) and isinstance(facts.get("install"), dict) and isinstance(facts.get("ancestors"), dict)
            and isinstance(facts.get("sys_path"), list)):
        return errs + ["deployment facts missing"]
    for r in writable_roots:
        if _within(install_root, r):
            errs.append("the installation is inside a writable root (%s)" % safety.frag(r))
        elif _within(r, install_root):
            errs.append("the installation contains a writable root (%s)" % safety.frag(r))

    def writable(f):
        return _writable_fact(f, uid, gids)

    def chain_errs(path, d, what):
        out, comps = [], _chain(path)
        for i, p in enumerate(comps):
            if p not in d:
                return ["%s: missing fact for %s" % (what, safety.frag(p))]
            f = d[p]
            if f is None:
                continue
            if not writable(f):
                continue
            if i == 0:
                out.append("%s is writable by the agent (%s)" % (what, safety.frag(p)))
                continue
            child = d.get(comps[i - 1])
            if f["mode"] & stat.S_ISVTX and child is not None and child["uid"] != uid and f["uid"] != uid and not f.get("acl"):
                continue
            out.append("%s: ancestor writable by the agent (%s)" % (what, safety.frag(p)))
        return out
    inst = facts["install"]
    if inst.get(install_root) is None:
        errs.append("installation root: missing fact")
    for p, f in sorted(inst.items()):
        if not (p == install_root or _within(p, install_root)):
            continue
        if f is None:
            errs.append("installation: missing fact for %s" % safety.frag(p))
        elif stat.S_ISLNK(f["mode"]):
            errs.append("installation: symlink inside the installation (%s)" % safety.frag(p))
        elif writable(f):
            errs.append("installation: writable by the agent (%s)" % safety.frag(p))
    errs += chain_errs(install_root, dict(facts["ancestors"], **{install_root: inst.get(install_root)}), "installation root")
    for d in facts["sys_path"]:
        if not (isinstance(d, dict) and d):
            errs.append("sys.path: malformed facts")
            continue
        entry = max(d, key=len)
        if any(_within(entry, r) for r in writable_roots):
            errs.append("sys.path entry inside a writable root (%s)" % safety.frag(entry))
        errs += chain_errs(entry, d, "sys.path entry")
    return list(dict.fromkeys(errs))


DEPLOYMENT_PASS_TTL = 30.0          # seconds a PASSING check is reused for the same inputs; a failure is never cached
_DEPLOY_PASS = {}


def deployment_cache_clear():
    _DEPLOY_PASS.clear()


def deployment_check(ctx):
    """The gate's start-up check on THIS process and host (B0F F1): -> list of errors ([] = acceptable). decide() refuses to decide
    (park gate_error) unless it is empty. A pass is reused for DEPLOYMENT_PASS_TTL seconds for the same (installation, writable roots,
    agent identity, gate uid, sys.path): an agent that cannot write an entry cannot change its owner or mode either, so only the host
    owner can turn a pass into a failure inside that window. A failure is re-evaluated on every call."""
    try:
        roots = _roots(ctx)
    except ValueError as e:
        return [str(e)]
    install = roots["kit"][0]
    writable = sorted({r for k, v in roots.items() if k != "kit" for r in v})
    key = (install, tuple(writable), canonical(ctx["agent"]), os.geteuid(), tuple(x for x in sys.path if isinstance(x, str)), os.getcwd())
    now = time.monotonic()
    if _DEPLOY_PASS.get(key, 0) > now:
        return []
    errs = deployment_errors(install, writable, ctx.get("agent"), os.geteuid(), deployment_facts(install),
                             os_gids=host_gids(_agent(ctx["agent"])[0]))
    if not errs:
        if len(_DEPLOY_PASS) > 256:
            _DEPLOY_PASS.clear()
        _DEPLOY_PASS[key] = now + DEPLOYMENT_PASS_TTL
    return errs


def _cwd(call, roots):
    c = call.get("cwd")
    if c is None:
        return roots["workdir"][0]
    if not (isinstance(c, str) and c and "\0" not in c and len(c) <= PATH_ARG_MAX):
        raise ValueError("cwd must be a non-empty string of at most PATH_ARG_MAX characters")
    return _realpath(os.path.join(roots["workdir"][0], c))


def _stat(path, follow=True):
    """os.stat / os.lstat, or None when the path does not exist. Only absence (ENOENT, ENOTDIR) means "no file": any other error raises
    (the gate parks gate_error), because os.path.isfile and friends would answer False and the file's checks would be skipped."""
    try:
        return os.stat(path) if follow else os.lstat(path)
    except OSError as e:
        if e.errno in (errno.ENOENT, errno.ENOTDIR):
            return None
        raise


def _isfile(path):
    st = _stat(path)
    return st is not None and stat.S_ISREG(st.st_mode)


def _isdir(path):
    st = _stat(path)
    return st is not None and stat.S_ISDIR(st.st_mode)


def _islink(path):
    st = _stat(path, False)
    return st is not None and stat.S_ISLNK(st.st_mode)


def _realpath(path):
    """os.path.realpath, raising where it would silently leave a component unresolved (it swallows lstat errors). A name too long to
    exist stays unresolved, as in _target."""
    real = os.path.realpath(path)
    try:
        _stat(path, False)
        _stat(path)
    except OSError as e:
        if e.errno != errno.ENAMETOOLONG:
            raise
    return real


def _resolve(p, cwd):
    """-> (lexical form, real target). The real target is realpath of the ORIGINAL joined path: symlinks are resolved component by
    component BEFORE any `..` is applied, as the kernel does (B0C E1). The lexical form is only an extra candidate for checks."""
    if not (isinstance(p, str) and p and "\0" not in p and len(p) <= PATH_ARG_MAX) or p.startswith("~"):
        raise ValueError("a path argument must be a non-empty string of at most PATH_ARG_MAX characters without NUL or ~")
    joined = os.path.join(cwd, p)
    return os.path.normpath(joined), _realpath(joined)


def _fold(p):
    """Case/Unicode-folded view, used ONLY to add protection (never to widen confinement): NFKC + casefold (B0C E3)."""
    return unicodedata.normalize("NFKC", p).casefold()


def _target(path, budget=None):
    """Descriptor input for a resolved path: content hash and (st_dev, st_ino) identity; None/None when absent. `budget`: the caller's
    _Budget (B0I #6: one per action)."""
    try:
        st = os.stat(path)
    except OSError as e:
        if e.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG):   # cannot name an existing object; anything else -> raise
            raise
        return {"path": path, "sha256": None, "dev": None, "ino": None}
    return {"path": path, "sha256": _sha_file(path, budget), "dev": st.st_dev, "ino": st.st_ino}


class _Snap:
    """One object, one fd, one byte stream (B0D-DECISIONS.md D1): the credential scan, the content hash, identity and link count all
    describe the SAME opened object."""
    __slots__ = ("target", "regular", "nlink", "hit", "isdir")

    def __init__(self, target, regular=False, nlink=0, hit=False, isdir=False):
        self.target, self.regular, self.nlink, self.hit, self.isdir = target, regular, nlink, hit, isdir


def _snapshot(path, cr=None, budget=None, code=False):
    """Open `path` (a realpath) by descriptor with O_NOFOLLOW per component (as open_checked does), fstat it and, for a regular file,
    read it ONCE: sha256 of those bytes, and (when `cr` is given) the credential scan of the same bytes. Absent -> sha/dev/ino None.
    A component that is now a symlink, an unreadable file or any other error raises (the gate parks)."""
    try:
        fd = _walk_open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as e:
        if e.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG):
            raise
        return _Snap({"path": path, "sha256": None, "dev": None, "ino": None})
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return _Snap({"path": path, "sha256": None, "dev": st.st_dev, "ino": st.st_ino}, False, st.st_nlink,
                         isdir=stat.S_ISDIR(st.st_mode))
        h, keep, size = hashlib.sha256(), [], 0
        limit = cr["content_scan_max_bytes"] if cr else 0
        for chunk in iter(lambda: os.read(fd, 1 << 20), b""):
            if budget is not None:
                budget.check()                 # B0H #8: hashing a huge file is bounded by the confine budget
            h.update(chunk)
            if size <= limit:
                keep.append(chunk)
            size += len(chunk)
        hit = False
        if cr:
            hit = content_sensitive(b"".join(keep)[:limit + 1], size, cr, budget, code)  # trunc-ok: scan window; larger = a hit
        return _Snap({"path": path, "sha256": h.hexdigest(), "dev": st.st_dev, "ino": st.st_ino}, True, st.st_nlink, hit)
    finally:
        os.close(fd)


class BudgetExceeded(ValueError):
    """confine() ran past CONFINE_BUDGET_S (B0G #2). A ValueError, so the gate parks gate_error, except for a search (B0H #13)."""


class SearchTooLarge(ValueError):
    """B0H #13: a search walk exceeded search_max_files or the confine budget. analyze() records it; decide() denies
    `search_too_large` so the planner narrows the path instead of the item parking silently."""


class _Budget:
    """Wall-clock budget of one confine() call (B0G #2). check() raises BudgetExceeded once exceeded."""
    __slots__ = ("deadline",)

    def __init__(self, seconds=None):
        self.deadline = time.monotonic() + (CONFINE_BUDGET_S if seconds is None else seconds)

    def check(self):
        if time.monotonic() > self.deadline:
            raise BudgetExceeded("confine() exceeded its time budget (CONFINE_BUDGET_S): narrow the call")


def _content_hit(path, cr, budget=None, code=False):
    """True when a regular file's content looks secret-bearing, or is too large to prove clean. `path` is a realpath, opened without
    following symlinks and without blocking (B0H #11): an object that is not a regular file (e.g. a FIFO swapped in after an isfile
    check) is a hit. Unreadable -> raises (gate_error)."""
    limit = cr["content_scan_max_bytes"]
    fd = _walk_open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return True
        if st.st_size > limit:
            return True
        keep, n = [], 0
        for chunk in iter(lambda: os.read(fd, 1 << 20), b""):
            keep.append(chunk)
            n += len(chunk)
            if n > limit:
                break
    finally:
        os.close(fd)
    data = b"".join(keep)
    return content_sensitive(data[:limit + 1], max(n, st.st_size), cr, budget, code)  # trunc-ok: scan window; larger = a hit


def _key_tokens(key):
    return [t.lower() for t in _KEY_TOKENS.findall(key)]


_TARGETS = {}


def _joined_terms(terms):
    k = tuple(terms)
    if k not in _TARGETS:
        if len(_TARGETS) > 64:
            _TARGETS.clear()
        joined = frozenset(t.replace("_", "") for t in terms)
        _TARGETS[k] = (joined, max(map(len, joined), default=0))
    return _TARGETS[k]


def _may_be_sensitive(key, terms):
    """Cheap necessary condition of sensitive_key: a term (underscores removed) occurs in the key's ASCII letters and digits."""
    flat = _KEY_SEPARATORS.sub("", key).lower()
    return any(t in flat for t in _joined_terms(terms)[0])


def sensitive_key(key, terms):
    """A key is credential-like when its name tokens (camelCase / non-alphanumeric split, lowercased) contain one of the policy's
    `sensitive_keys` terms as a contiguous token sequence (`auth` matches `auth_token`, not `author`), or (B0G #4) when a concatenation
    of ADJACENT tokens equals a term with its underscores removed: `passWord`, `PassPhrase`, `APIkey` (`ap`+`ikey`). A single token is
    compared whole, so `author` != `auth` and `tokens` != `token`. Bounded by the longest term."""
    if not _may_be_sensitive(key, terms):      # most keys: no tokenising in Python (a key can be megabytes)
        return False
    toks = _key_tokens(key)
    for term in terms:
        tt = term.split("_")
        if any(toks[i:i + len(tt)] == tt for i in range(len(toks) - len(tt) + 1)):
            return True
    joined, longest = _joined_terms(terms)
    for i in range(len(toks)):
        acc = ""
        for j in range(i, len(toks)):
            acc += toks[j]
            if len(acc) > longest:
                break
            if acc in joined:
                return True
    return False


def _cred_name(paths, cr):
    """B0G #5: for prose/plain-text types (`name_rule_extensions`) the basename's stem is evidence: `token.txt`, `api_key.md`."""
    exts, terms = cr.get("name_rule_extensions", ()), cr["sensitive_keys"]
    for p in paths:
        base = os.path.basename(p.rstrip("/"))
        if "." in base:
            stem, ext = base.rsplit(".", 1)
            if ext.lower() in exts and stem and sensitive_key(stem, terms):
                return True
    return False


def _unquote(k):
    if len(k) >= 2 and k[0] in "\"'" and k[-1] == k[0]:
        inner = k[1:-1]
        if "\\" in inner:
            try:
                return json.loads('"' + inner.replace('"', '\\"') + '"') if k[0] == "'" else json.loads(k)
            except ValueError:
                return inner
        return inner
    return k


def _value_present(v):
    """A value counts unless it is empty or an explicit null/empty literal (closing brackets/separators after it ignored)."""
    v = v.strip().rstrip(",;)]}").strip()
    return v not in ("", '""', "''", "null", "None", "nil", "{}", "[]", "~")


def structured_hit(text, terms, budget=None, code=False):
    """Bounded structured parsers (B0F F2, second layer): a whole-document JSON parse that sees every object pair (nested objects,
    arrays, duplicated keys, \\uXXXX-escaped keys), then a line scanner for dotenv / INI / simple YAML / code assignments. A JSON nesting
    too deep to parse is a hit (fail closed). `code` (B0H #7): the file is source code (kv_code_extensions), so a key/value match counts
    only when _code_value() accepts its value."""
    hit, seen = [], [0]

    def pairs(ps):
        for k, v in ps:
            seen[0] += 1
            if budget is not None and seen[0] % 64 == 0:
                budget.check()                 # json.loads runs no other check: the walk over its keys is bounded here
            if not hit and isinstance(k, str) and v not in (None, "", [], {}):
                # a key too long to tokenise in bounded time counts when it names a term at all (fail closed)
                if _may_be_sensitive(k, terms) if len(k) > KEY_SCAN_MAX else sensitive_key(k, terms):
                    hit.append(True)
        return dict(ps)
    if text.lstrip().startswith(("{", "[")):
        try:
            json.loads(text, object_pairs_hook=pairs)
        except RecursionError:
            return True
        except BudgetExceeded:                 # a ValueError: it must not pass as "not JSON"
            raise
        except ValueError:
            pass
        if hit:
            return True
    line_end, per_line, total = -1, 0, 0
    for m in _KV.finditer(text):
        k = m.start(1)
        if k > line_end:
            line_end = text.find("\n", k)
            line_end = len(text) if line_end < 0 else line_end
            per_line = 0
        per_line += 1
        total += 1
        if per_line > KV_MAX_PER_LINE or total > KV_MAX_PER_FILE:
            return True                        # B0G #2: too many assignments to scan in bounded time: fail closed
        if budget is not None and total % 1000 == 0:
            budget.check()
        if sensitive_key(_unquote(m.group(1)), terms) and (_code_value(m.group(2)) if code else _value_present(m.group(2))):
            return True
    return False


# B0H #7: value shapes for the code key/value rule
_ANNOT = re.compile(r"[A-Za-z_][\w.]*(?:\[[^\]=\n]{0,128}\])?\??[ \t]*=(?!=)[ \t]*")
_LIT_PREFIX = re.compile(r"(?:[rRbBuUfF]{1,2}|@|\$)?")
_STR_LIT = re.compile(r"""(?:[rRbBuUfF]{1,2}|@|\$)?(?:"((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)'|`([^`\n]*)`)""")
_BARE = re.compile(r"""[^\s,;)\]}'"`(\[{]+""")
_IDENT = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\Z")
_NUMBER = re.compile(r"[-+]?(?:0[xX][0-9a-fA-F_]+|0[oO][0-7_]+|0[bB][01_]+|[0-9][0-9_]*(?:\.[0-9_]*)?(?:[eE][-+]?[0-9]+)?)[jJlLuUfF]?\Z")
CODE_LITERAL_MIN = 6
_OPENERS_MAX = 4


_LIT_START = re.compile(r"""(?:[rRbBuUfF]{1,2}|@|\$)?["'`]""")
_GO_COMPOSITE = re.compile(r"\[[0-9]*\]\*?[A-Za-z_][\w.]*\{")      # B0K #2: Go `[]string{`, `[4]int{`, `[]*T{`
_COMMENT_START = ("#", "//", "/*")


def _literal(v):
    """B0I #1: (length, end index) of the quoted literal `v` starts with (optional r/b/u/f, @ or $ prefix), or None when it starts with
    none. Triple quotes are tried BEFORE single quotes (`\"\"\"abc\"\"\"` is not the empty literal `\"\"`); a triple-quoted literal not closed
    within `v` (it goes on to later lines) cannot be shown short -> float('inf') (fail closed). B0K #2: neither can one whose first
    closing triple quote follows a backslash (`\\\"\"\"` is an escaped quote, not the close)."""
    i = _LIT_PREFIX.match(v).end()
    for q in ('"""', "'''"):
        if v.startswith(q, i):
            j = v.find(q, i + 3)
            if j < 0 or v[j - 1] == "\\":
                return float("inf"), len(v)
            return j - i - 3, j + 3
    m = _STR_LIT.match(v)
    return (len(next(g for g in m.groups() if g is not None)), m.end()) if m else None


def _literal_len(v):
    r = _literal(v)
    return None if r is None else r[0]


def _code_value(v):
    """B0H #7: does a key/value match in SOURCE CODE carry a literal value? After an optional type annotation (`password: str = ...`)
    and the `=` of Go's `:=`: True when the value starts with a quoted literal (optional r/b/u/f, @ or $ prefix; triple quotes first,
    B0I #1) of at least CODE_LITERAL_MIN characters, or is a bare word of at least that length that is not an identifier, a dotted
    name, a number, a call or an index (`re.compile(...)`, `os.environ[...]`, `self.tok` do not count). B0I #1: a value opening with
    `(` or `[` (up to _OPENERS_MAX nested) counts when its FIRST element is such a literal: `("...")`, `['...']`; a tuple whose first
    element is a short name (`("name", "pattern")`) or not a literal does not. B0K #2, fail closed (True) like an unterminated triple
    quote: more than _OPENERS_MAX openers; nothing or only a comment after an opener (the element is on a later line); a `{` opener
    (also Go's `[]T{`) unless closed at once (`{}`); a first literal directly followed by another literal (implicit concatenation)."""
    v = v.lstrip(" \t")
    if v.startswith("="):
        v = v[1:].lstrip(" \t")
    m = _ANNOT.match(v)
    if m and _literal_len(v) is None:
        v = v[m.end():]
    opened = 0
    while True:
        g = _GO_COMPOSITE.match(v)
        if g or v.startswith("{"):
            return not v[g.end() if g else 1:].lstrip(" \t").startswith("}")     # B0K #2: a non-empty `{...}` counts as long
        if not v.startswith(("(", "[")):
            break
        if opened >= _OPENERS_MAX:
            return True                                # B0K #2: more openers than the scan follows: fail closed
        v, opened = v[1:].lstrip(" \t"), opened + 1
    if opened and (not v or v.startswith(_COMMENT_START)):
        return True                                    # B0K #2: the element is on a later line: fail closed, like an open `"""`
    lit = _literal(v)
    if lit is not None:
        if _LIT_START.match(v[lit[1]:].lstrip(" \t")):
            return True                                # B0K #2: implicit concatenation (`"ab" "..."`): the whole value is unknown
        return lit[0] >= CODE_LITERAL_MIN
    if opened:
        return False
    m = _BARE.match(v)
    if not m:
        return False
    w, nxt = m.group(0), v[m.end():m.end() + 1]
    return not (len(w) < CODE_LITERAL_MIN or nxt in ("(", "[") or _IDENT.match(w) or _NUMBER.match(w))


def code_kv(paths, cr):
    """B0H #7: the narrowed key/value rule applies only when EVERY name of the file (lexical and resolved) has a code extension
    (`kv_code_extensions`), lowercased and folded."""
    exts = cr.get("kv_code_extensions") or ()
    for p in paths:
        base = os.path.basename(p.rstrip("/"))
        if "." not in base:
            return False
        e1, e2 = base.rsplit(".", 1)[1].lower(), _fold(base).rsplit(".", 1)[-1]
        if e1 not in exts or e2 not in exts:
            return False
    return bool(paths)


def content_sensitive(data, size, cr, budget=None, code=False):
    """Best-effort content layer (B0F F2) for one file's bytes: too large to prove clean, an encoding the scan cannot read reliably
    (any NUL byte, a UTF-16/UTF-32 BOM), a token shape or content pattern on the Latin-1 or UTF-8 view, or a structured key hit. NOT
    complete (B0F-DECISIONS.md "Residual risk"): the file TYPE rule is the boundary, this only adds hits for known-safe types."""
    if size > cr["content_scan_max_bytes"] or b"\0" in data or data.startswith(_UNSCANNABLE_BOMS):
        return True
    latin = data.decode("latin-1")
    utf8 = data.decode("utf-8", "replace")
    for t in ((latin,) if utf8 == latin else (latin, utf8)):
        if safety.token_shaped(t) or any(re.search(x, t) for x in cr["content_patterns"]):
            return True
    if budget is not None:
        budget.check()
    return structured_hit(utf8, cr["sensitive_keys"], budget, code)


def _sha_file(path, budget=None):
    """sha256 of a regular file (`path` a realpath), or None. Opened without following symlinks and without blocking, then fstat'ed
    (B0H #11): a FIFO swapped in after the isfile check yields None instead of blocking. Bounded by the budget (B0H #8)."""
    if not _isfile(path):
        return None
    budget = budget or _Budget()
    try:
        fd = _walk_open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as e:
        if e.errno in (errno.ENOENT, errno.ENOTDIR):
            return None
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        h = hashlib.sha256()
        for chunk in iter(lambda: os.read(fd, 1 << 20), b""):
            budget.check()
            h.update(chunk)
        return h.hexdigest()
    finally:
        os.close(fd)


def _rel(p, root):
    return os.path.relpath(p, root).replace(os.sep, "/")


def _protected(paths, roots, c):
    """Exact AND folded comparison (a case/Unicode alias of a protected path counts as protected; B0C E3)."""
    views = [(p, f) for p in paths for f in (lambda x: x, _fold)]
    for e in c["protected"]:
        for root in roots[e["root"]]:
            for p, f in views:
                fp, fr = f(p), f(root)
                if _within(fp, fr) and re.search(e["match"], "" if fp == fr else _rel(fp, fr)):
                    return True
    return False


def _harness_links(roots, cwd, check, h):
    """D-156 follow-up (the D-155 idea for git link targets): [(link path, realpath target)] for every symlink at a place the agent
    harness loads code or settings hooks from, named by the registry's `confinement.harness_links` (`h`), under each base: every
    workdir root and every ancestor of the call's cwd inside one. Per base: each name in `base_entries`, every entry of `config_dir`
    (followed if it is itself a link), and every entry of each `config_subdirs` directory under it. Nested config directories elsewhere in the tree are not enumerated. Any lstat, readlink or listing
    error raises GitdirError (the gate parks; D-153: an error is never "no link")."""
    bases, d = list(roots["workdir"]), cwd
    while any(_within(d, r) for r in roots["workdir"]):
        bases.append(d)
        if os.path.dirname(d) == d:
            break
        d = os.path.dirname(d)
    out = []
    for b in dict.fromkeys(bases):
        check()
        for n in h["base_entries"]:
            st = gitdir._lstat(os.path.join(b, n))
            if st is not None and stat.S_ISLNK(st.st_mode):
                out.append((os.path.join(b, n), gitdir._realpath(os.path.join(b, n))))
        cc = os.path.join(b, h["config_dir"])
        for d in [cc] + [os.path.join(cc, sub) for sub in h["config_subdirs"]] + [os.path.join(b, e) for e in h["entry_dirs"]]:
            check()
            out.extend(gitdir.link_entries(d))
    return out


def _link_alias_protected(paths, roots, c, links):
    """True when a path lies in (or is) the target of a harness link and the same path reached THROUGH the link is a protected resource:
    the target is judged by the names the harness reads it under (a linked config directory's `rules/` stays as allowed as a real one's).
    Exact and folded comparison, as _protected."""
    for lnk, tgt in links:
        for p in paths:
            for f in (lambda x: x, _fold):
                fp, ft = f(p), f(tgt)
                if _within(fp, ft):
                    rel = os.path.relpath(fp, ft)
                    if _protected([lnk if rel == "." else os.path.join(lnk, rel)], roots, c):
                        return True
    return False


def _protected_any(paths, roots, c, links):
    """Every write check of a path against the protected resources: the registry patterns (`_protected`) and, through the harness links
    (`_harness_links`), the names a link target is read under (`_link_alias_protected`). Write call sites use this, never `_protected`
    alone."""
    return _protected(paths, roots, c) or _link_alias_protected(paths, roots, c, links)


def _cred_path(paths, cr, allowed):
    """Credential path patterns on the path RELATIVE to the allowed root containing it (a root's own name, e.g. a workdir called
    `secret-app`, is not evidence about the file), on the absolute path otherwise."""
    def view(p):
        r = next((r for r in allowed if _within(p, r)), None)
        return p.replace(os.sep, "/") if r is None else _rel(p, r)
    return any(re.search(x, view(p)) for p in paths for x in cr["path_patterns"])


def _safe_name(n, st):
    return n in st["safe_names"] or ("." in n and n.rsplit(".", 1)[1] in st["safe_extensions"])


def cred_type(paths, cr, allowed):
    """B0F F2 type rule: True (credential-sensitive) unless EVERY path is a known-safe type: no component (relative to the allowed root
    containing it, else absolute) starts with `.`, and both the ASCII-lowercased and the NFKC-casefolded basename are in safe_names or
    end in a safe extension. A folded alias can only make a file sensitive, never safe."""
    st = cr["safe_types"]
    for p in paths:
        r = next((r for r in allowed if _within(p, r)), None)
        parts = [x for x in (p.replace(os.sep, "/") if r is None else _rel(p, r)).split("/") if x]
        if not parts or any(x.startswith(".") for x in parts):
            return True
        base = parts[-1]
        if _safe_name(base.lower(), st) and _safe_name(_fold(base), st):
            continue
        if cr.get("_local") and _local_safe(p, base, cr["_local"]):
            continue
        return True
    return False


def _local_safe(p, base, local):
    """B0G #1 c): a per-repository rule [(repo realpath, rule)] covers `p` (under the repository and the rule's prefix) and both the
    lowercased and the folded basename qualify. Called only after the dot-component check, so a dotfile is never made safe. B0H #6: a
    repository-wide (prefix "") `safe_names` entry matches the top-level path only."""
    def ok(n, r, rel):
        if ("." in n and n.rsplit(".", 1)[1] in r["safe_extensions"]) or (r["no_extension"] and "." not in n):
            return True
        return n in r["safe_names"] and (r["prefix"] != "" or "/" not in rel)
    for repo, r in local:
        if p != repo and _within(p, repo):
            rel = _rel(p, repo)
            if rel.startswith(r["prefix"]) and ok(base.lower(), r, rel) and ok(_fold(base), r, rel):
                return True
    return False


def local_safe_errors(doc, cr):
    """Validate a per-repository safe-types file (B0G #1 c, B0H #6). -> list of errors. A rule may only name an extension from the
    ALLOWLIST `local_safe_types.allowed_extensions` (or a built-in safe extension), never one a credential path pattern matches or
    `forbidden_extensions` lists, nor (repository-wide, prefix "") a `forbidden_repo_wide` config type or extension-less files. A
    `safe_names` entry needs an allowed extension, or (extension-less) membership in `allowed_bare_names`. An entry may carry
    `search_prune` (B0H #2): relative directory prefixes the search walk does not enter."""
    ls, pats = cr["local_safe_types"], cr["path_patterns"]
    allowed = set(ls.get("allowed_extensions", ())) | set(cr["safe_types"]["safe_extensions"])
    bare = set(ls.get("allowed_bare_names", ()))

    def pat(n):
        return any(re.search(x, n) for x in pats)
    if not (isinstance(doc, dict) and set(doc) - {"_comment"} == {"version", "repos"} and doc["version"] == 1
            and not isinstance(doc["version"], bool) and isinstance(doc["repos"], dict)):
        return ["needs exactly version 1 and repos"]
    errs = []
    for key, e in doc["repos"].items():
        if not (isinstance(key, str) and os.path.isabs(key) and "\0" not in key and os.path.normpath(key) == key):
            errs.append("a repos key must be an absolute normalised path (the workdir's realpath)")
        if not (isinstance(e, dict) and set(e) - {"search_prune"} == {"reason", "rules"} and isinstance(e["reason"], str)
                and e["reason"].strip() and isinstance(e["rules"], list)):
            errs.append("a repository entry needs a non-empty reason, a rules list and optionally search_prune")
            continue
        if not (e["rules"] or e.get("search_prune")):
            errs.append("a repository entry needs at least one rule or search_prune prefix")
        if "search_prune" in e and not (isinstance(e["search_prune"], list) and e["search_prune"]
                                        and all(isinstance(x, str) and x and _LOCAL_PREFIX.match(x) for x in e["search_prune"])):
            errs.append("search_prune needs a non-empty list of relative directory prefixes ending in /")
        for r in e["rules"]:
            if not (isinstance(r, dict) and set(r) == {"prefix", "safe_extensions", "safe_names", "no_extension"}
                    and isinstance(r["prefix"], str) and _LOCAL_PREFIX.match(r["prefix"]) and isinstance(r["no_extension"], bool)
                    and isinstance(r["safe_extensions"], list) and all(isinstance(x, str) and _SAFE_TOKEN.match(x) for x in r["safe_extensions"])
                    and isinstance(r["safe_names"], list) and all(isinstance(x, str) and _SAFE_NAME.match(x) for x in r["safe_names"])):
                errs.append("a rule needs prefix (relative, ends in /, or empty), safe_extensions, safe_names and no_extension")
                continue
            wide = r["prefix"] == ""
            for x in r["safe_extensions"]:
                if (x not in allowed or x in ls["forbidden_extensions"] or (wide and x in ls["forbidden_repo_wide"]) or pat("x." + x)
                        or pat(x)):
                    errs.append("extension %s may not be made safe%s" % (safety.frag(x), " repository-wide" if wide else ""))
            for n in r["safe_names"]:
                ext = n.rsplit(".", 1)[1] if "." in n else None
                if (pat(n) or (ext is None and n not in bare)
                        or (ext is not None and (ext in ls["forbidden_extensions"] or ext not in allowed))):
                    errs.append("name %s may not be made safe" % safety.frag(n))
            if wide and r["no_extension"]:
                errs.append("no_extension needs a reviewed prefix")
    return errs


def _local_rules(roots, c, agent=None):
    """-> (rules [(repo, rule)], descriptor binding or None, search_prune prefixes). Reads `local_safe_types.file` at the top of every
    agent_config root without following symlinks; it must be a regular file with one link. B0H #4: a root that lies inside a read or
    write root or the workdir is NOT a policy source (its file is repository content) and is skipped; a file the agent uid could rewrite
    or swap (it or an ancestor writable by the agent, `agent` = (uid, gids), host gids added) is refused. Malformed or unsafe ->
    ValueError (the gate parks)."""
    cr = c["credentials"]
    name, repo = cr["local_safe_types"]["file"], roots["workdir"][0]
    trees = [r for k in sorted(set(c["roots"]["read"]) | set(c["roots"]["write"])) for r in roots[k]] + roots["workdir"]
    uid, gids = agent if agent is not None else (None, [])
    if uid is not None:
        gids = set(gids) | (host_gids(uid) or set())
    rules, srcs, prune = [], [], []
    for root in roots["agent_config"]:
        if any(_within(root, t) for t in trees):
            continue                                   # B0H #4: inside the workdir or a read/write root: repository content
        path = os.path.join(root, name)
        try:
            fd = _walk_open(path, os.O_RDONLY | os.O_NONBLOCK)
        except OSError as e:
            if e.errno in (errno.ENOENT, errno.ENOTDIR):
                continue
            raise ValueError("local safe-types file cannot be opened without following a symlink")
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > LOCAL_SAFE_MAX_BYTES:
                raise ValueError("local safe-types file must be a regular, singly-linked file of at most %d bytes" % LOCAL_SAFE_MAX_BYTES)
            if uid is not None and _agent_can_replace(path, uid, gids, {"uid": st.st_uid, "gid": st.st_gid, "mode": st.st_mode,
                                                                         "acl": (_fact(path) or {"acl": True})["acl"]}):
                raise ValueError("local safe-types file (or a directory above it) is writable by the agent uid")
            data = os.read(fd, LOCAL_SAFE_MAX_BYTES + 1)
        finally:
            os.close(fd)
        doc = json.loads(data.decode("utf-8"))
        errs = local_safe_errors(doc, cr)
        if errs:
            raise ValueError("invalid local safe-types file: %d error(s) (autonomy_policy.local_safe_errors)" % len(errs))
        e = doc["repos"].get(repo)
        if e:
            rules += [(repo, r) for r in e["rules"]]
            prune += [os.path.join(repo, x) for x in e.get("search_prune", ())]
            src = {"file": path, "reason": e["reason"], "rules": e["rules"]}
            if "search_prune" in e:
                src["search_prune"] = e["search_prune"]
            srcs.append(src)
    return rules, ({"sources": srcs} if srcs else None), sorted(set(prune))


def _dot_component(paths, allowed):
    """True when a component of a path (relative to the first allowed root containing it, else absolute) starts with `.`. A root itself
    has no components (B0H #1: `relpath(root, root)` is `.`, which made every search of a whole root look like a dot directory)."""
    for p in paths:
        r = next((r for r in allowed if _within(p, r)), None)
        if r is not None and p == r:
            continue
        if any(x.startswith(".") for x in (p.replace(os.sep, "/") if r is None else _rel(p, r)).split("/") if x):
            return True
    return False


def confine(call, reg, ctx, local=None, out=None):
    """-> (extra capability set, inputs [{path, sha256}]) for a tool class with a `confine` entry; (empty, []) otherwise. Raises on
    anything it cannot decide (bad context, bad path, unreadable file, too many files to search, time budget exceeded): the gate parks
    (fail closed). `local` = a precomputed _local_rules() result; `out` (a dict) receives `excludes` and `search_targets` (search only,
    B0G #1 b, B0H #1/#5; `search_reals`, B0I #10) and `local_policy` (the per-repository safe-types binding or None, B0G #1 c), which analyze() binds into the
    descriptor. A search that exceeds search_max_files or the budget raises SearchTooLarge (B0H #13)."""
    cls, args = _parts(call, reg)
    t = reg["tools"].get(cls) or {}
    cf, c = t.get("confine"), reg["confinement"]
    out = {} if out is None else out
    if not cf:
        return frozenset(), []
    budget = _Budget()
    roots = _roots(ctx)
    cwd = _cwd(call, roots)
    rules, binding, prune = local if local is not None else _local_rules(roots, c, _agent(ctx["agent"]))
    cr, op, caps, inputs, excludes, targets, reals = dict(c["credentials"], _local=rules), cf["op"], set(), [], set(), set(), set()
    klass = {}
    allowed = [r for name in c["roots"]["write" if op == "write" else "read"] for r in roots[name]]
    given = [args[a] for a in cf["args"] if a in args]
    if not given and op in ("read", "write"):
        raise ValueError("a path argument is required")
    cred = c["credentials_capability"]
    links = None
    try:
        for p in given or ["."]:
            budget.check()
            lex, real = _resolve(p, cwd)
            both = (lex, real)
            if not all(any(_within(x, r) for r in allowed) for x in both):
                caps.add(c["outside_capability"][op])
            typ = op == "read" and cred_type(both, cr, allowed)
            snap = (_snapshot(real, cr if op == "read" and not typ else None, budget, code_kv(both, cr))
                    if op in ("read", "write") else None)
            if snap and snap.target["ino"] is not None and not (snap.regular or snap.isdir):   # FIFO, device: opening may block
                raise ValueError("a read or write target must be a regular file or a directory")
            if op == "write" and links is None:
                links = _harness_links(roots, cwd, budget.check, c["harness_links"])
            if op == "write" and (_protected_any(both, roots, c, links) or (snap.regular and snap.nlink > 1)   # D-156: + harness link targets
                                  or gitdir.control_reason(both, budget.check, allowed, allowlist=git_allowlist(reg))):   # GITDIR-DECISIONS.md (+ S1c2 G4, S1c3)
                caps.add(c["protected_capability"])
            if op in ("read", "write", "search") and _cred_path(both, cr, allowed):
                caps.add(cred)
            if op in ("read", "search") and _cred_name(both, cr):               # B0G #5: name evidence (read/search, not write)
                caps.add(cred)
            if op == "read" and snap.regular and (typ or snap.hit or snap.nlink > 1):   # D2; B0F F2 type rule
                caps.add(cred)
            if op in ("read", "write"):
                inputs.append(snap.target)                                      # the object classified above, not a re-capture
            if op in ("search", "list") and _stat(real) is not None and not (_isfile(real) or _isdir(real)):   # an explicit path is opened
                raise ValueError("a search or list target must be a regular file or a directory")
            if op == "search":
                sc, ex = _search_caps(both, allowed, c, cr, budget, _pruner(roots["workdir"][0], prune), klass)
                caps |= sc
                excludes |= ex
                targets |= set(both)
                if os.path.isfile(real):
                    reals.add(real)                     # B0K #1: explicit FILE targets only; a directory never vouches for a file
    except BudgetExceeded:
        if op == "search":
            raise SearchTooLarge("search exceeded the confine budget: narrow the path")
        raise
    if op == "list" and "pattern" in args and _pattern_escapes(args["pattern"], _resolve(given[0], cwd)[1] if given else cwd, allowed, budget,
                                                                 _agent(ctx["agent"])):
        caps.add(c["outside_capability"][op])
    if op == "search":
        out["excludes"] = sorted(excludes)
        out["search_targets"] = sorted(targets)
        out["search_reals"] = sorted(reals)            # B0I #10: the realpath each explicit target had when checked
        counts = dict.fromkeys(EXCLUDE_CLASSES, 0)     # B0K #7: why each excluded path is withheld, counts only (no path)
        for e in excludes:
            counts[klass.get(e, "secret")] += 1
        out["exclude_counts"] = counts
    out["local_policy"] = binding
    return frozenset(caps), inputs


def _multiply_linked(real):
    """A regular file with more than one name may be another name of a protected or credential inode: realpath cannot tell (B0C E3,
    B0D D2)."""
    try:
        st = os.stat(real)
    except FileNotFoundError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_nlink > 1


def _brace_group(pat):
    """-> (start, end, alternatives) of the first closing `{...}` group with a comma of its own, else None."""
    stack = []
    for i, ch in enumerate(pat):
        if ch == "{":
            stack.append((i, []))
        elif ch == "," and stack:
            stack[-1][1].append(i)
        elif ch == "}" and stack:
            start, commas = stack.pop()
            if commas:
                cuts = [start] + commas + [i]
                return start, i, [pat[a + 1:b] for a, b in zip(cuts, cuts[1:])]     # trunc-ok: every alternative is kept
    return None


def _brace_expand(pat):
    """Every brace alternative of `pat` (an alternative may hold `/`, `..` or start a path). Over the bound -> SearchTooLarge."""
    done, todo = [], [pat]
    while todo:
        p = todo.pop()
        group = _brace_group(p)
        if group is None:
            done.append(p)
            continue
        start, end, alts = group
        todo.extend(p[:start] + a + p[end + 1:] for a in alts)                     # trunc-ok: substitution, once per alternative
        if len(done) + len(todo) > GLOB_CHECK_MAX_ALTERNATIVES:
            raise SearchTooLarge("glob pattern has more than GLOB_CHECK_MAX_ALTERNATIVES brace alternatives: narrow the pattern")
    return done


def _pattern_escapes(pat, base, allowed, budget, agent):
    """Glob pattern -> True when it may reach outside the read roots `allowed`. Checked per brace alternative, in two readings when
    there is a backslash: as written (an ordinary name character, never a separator) and with the escapes removed. A `..` component,
    `~` or NUL, and the literal prefix (components before the first pattern syntax), taken from `base` (the listed directory) when
    relative, must resolve inside; both are also checked with every backslash read as `/`. Every later directory component is then matched against the
    filesystem (_glob_walk; `agent` = (uid, gids), for directories the gate cannot read). Limits: `**` is taken not to follow links, and matches of the LAST component are not resolved (they are
    names in a directory inside the roots). Over GLOB_CHECK_MAX_ENTRIES or the budget -> SearchTooLarge."""
    if not (isinstance(pat, str) and len(pat) <= PATH_ARG_MAX):
        raise ValueError("a glob pattern must be a string of at most PATH_ARG_MAX characters")
    if "\0" in pat:
        return True
    variants = [pat] + ([re.sub(r"\\(.)", r"\1", pat)] if "\\" in pat else [])
    walks = {}                                             # (start, directory components) -> None: ordered, without repeats
    for alt in (a for v in variants for a in _brace_expand(v)):
        if alt.startswith("~"):
            return True
        # backslash as `/` first: only to refuse; the walk uses the components split on `/` alone
        for text in dict.fromkeys((alt.replace("\\", "/"), alt)):
            parts = text.split("/")
            if ".." in parts:
                return True
            lit = []
            for part in parts:
                if _GLOB_ANY.search(part):
                    break
                lit.append(part)
            if os.path.isabs(text):
                start = _realpath("/".join(lit) or "/")
            else:
                start = _realpath(os.path.join(base, "/".join(lit))) if lit else base
            inside = any(_within(start, r) for r in allowed)
            if not inside and (lit or os.path.isabs(text)):
                return True
        if not inside:
            continue                                       # the listed directory itself is checked as the path argument
        rest = [c for c in parts[len(lit):] if c not in ("", ".")]                  # trunc-ok: the components after the prefix
        dirs = tuple(rest[:-1])                                                     # trunc-ok: the last one only yields names
        if any(c != "**" for c in dirs):                   # `**` alone cannot go through a link: nothing to look at
            walks[(start, dirs)] = None
    seen_entries = [0]
    try:
        return any(_glob_walk(start, dirs, allowed, budget, seen_entries, agent) for start, dirs in walks)
    except BudgetExceeded:
        raise SearchTooLarge("glob pattern check exceeded the confine budget: narrow the pattern")


@functools.lru_cache(maxsize=256)
def _wild_tokens(comp):
    """A pattern component of `*`, `?`, `[...]` and plain characters -> a tuple of tokens ("*", "?", a character, or (negated, ranges)
    for a class). None when a class is not modelled exactly (unclosed, `^`, a backslash or `[` inside, a reversed range)."""
    out, i = [], 0
    while i < len(comp):
        if comp[i] != "[":
            out.append(comp[i])
            i += 1
            continue
        neg = comp[i + 1:i + 2] == "!"                                              # trunc-ok: one character look-ahead
        first = i + 1 + neg
        end = comp.find("]", first + 1)                                             # a leading `]` is a member
        if end < 0:
            return None
        body = comp[first:end]                                                      # trunc-ok: the whole class body
        if body.startswith("^") or "\\" in body or "[" in body:
            return None
        ranges, j = [], 0
        while j < len(body):
            if j + 2 < len(body) and body[j + 1] == "-":
                lo, hi, j = body[j], body[j + 2], j + 3
                if lo > hi:
                    return None
            else:
                lo, hi, j = body[j], body[j], j + 1
            ranges.append((lo, hi))
        out.append((neg, tuple(ranges)))
        i = end + 1
    return tuple(out)


def _one(token, ch):
    """Whether the `?`, class or character `token` may match `ch`, either case."""
    if token == "?":
        return True
    forms = (ch, ch.lower(), ch.upper())
    if isinstance(token, str):
        return token == ch or token.lower() == forms[1] or token.upper() == forms[2]
    neg, ranges = token
    return any(any(lo <= f <= hi for lo, hi in ranges if len(f) == 1) != neg for f in forms)


def _wild_match(comp, name):
    """Whether a component of `*`, `?`, `[...]` and plain characters may match `name`: wider than any engine (case ignored, `*` and a
    class match a leading dot, a name equal to the component matches). A class that is not modelled, and `?` or a class against a
    non-ASCII name (an engine may match bytes), match. No regex: the time is bounded by len(comp) * len(name)."""
    toks = _wild_tokens(comp)
    if toks is None or comp == name or (not name.isascii() and ("?" in comp or "[" in comp)):
        return True
    if len(toks) - toks.count("*") > len(name):
        return False
    i = j = 0
    star, mark = -1, 0
    while i < len(name):
        t = toks[j] if j < len(toks) else None
        if t == "*":
            star, mark, j = j, i, j + 1
        elif t is not None and _one(t, name[i]):
            i, j = i + 1, j + 1
        elif star >= 0:
            mark += 1
            i, j = mark, star + 1
        else:
            return False
    return all(t == "*" for t in toks[j:])                  # trunc-ok: the unconsumed rest of the component


def _agent_denied(path, agent, roots, listing=False):
    """True only when the mode bits show that the agent cannot get through `path`: an ancestor of its realpath, strictly below one of
    `roots`, that it may not search (the roots and above are taken as reachable), or, with `listing`, a directory it may not both read
    and search. For a non-owner any group or other bit counts as access (the group
    bits are also the ACL mask). Uid 0, or anything that cannot be examined, -> False."""
    uid, gids = agent

    def lacks(st, usr):
        if st.st_uid == uid:
            return not st.st_mode & usr
        return not st.st_mode & ((usr >> 3) | (usr >> 6))

    if uid == 0:
        return False
    real = os.path.realpath(path)
    d, above = os.path.dirname(real), []
    while any(d != r and _within(d, r) for r in roots):
        above.append(d)
        d = os.path.dirname(d)
    try:
        if any(lacks(os.stat(a), stat.S_IXUSR) for a in reversed(above)):
            return True
        if not listing:
            return False
        st = os.stat(real)
    except OSError:
        return False
    return lacks(st, stat.S_IRUSR) or lacks(st, stat.S_IXUSR)


def _dir_id(path, agent, roots):
    """-> (st_dev, st_ino) when `path`, links followed, is a directory, else None. A link loop, an over-long name, or a path the gate
    and the agent are both refused (_agent_denied) is no directory; any other error raises (the gate parks)."""
    try:
        st = os.stat(path)
    except OSError as e:
        if e.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.ENAMETOOLONG):
            return None
        if e.errno in (errno.EACCES, errno.EPERM) and _agent_denied(path, agent, roots):
            return None
        raise
    return (st.st_dev, st.st_ino) if stat.S_ISDIR(st.st_mode) else None


def _glob_walk(start, dirs, allowed, budget, count, agent):
    """Follow the directory components `dirs` of a pattern from `start` -> True when one of them may enter a directory whose realpath
    is outside `allowed`. `count` = [directories listed + directory and link entries seen], shared by the whole check: other entries
    cannot be entered, so they only cost time (the budget)."""
    def add(n):
        count[0] += n
        if count[0] > GLOB_CHECK_MAX_ENTRIES:
            raise SearchTooLarge("glob pattern check listed more than GLOB_CHECK_MAX_ENTRIES entries: narrow the pattern")

    def entries(d):
        """The directory and link entries of `d`."""
        budget.check()
        try:
            with os.scandir(d) as it:
                add(1)
                for n, e in enumerate(it, 1):
                    if n % 1024 == 0:
                        budget.check()
                    if e.is_symlink() or e.is_dir(follow_symlinks=False):
                        add(1)
                        yield e
        except OSError as e:                                # cannot list what the agent may be able to: raise (the gate parks)
            if e.errno in (errno.EACCES, errno.EPERM) and _agent_denied(d, agent, allowed, listing=True):
                return
            if e.errno not in (errno.ENOENT, errno.ENOTDIR):
                raise

    frontier = {_dir_id(start, agent, allowed): start}
    frontier.pop(None, None)
    for comp in dirs:
        nxt, walked = {}, set()
        for ident, d in frontier.items():
            if comp == "**":                                # every real directory below, itself included; links are not entered
                stack = [(ident, d)]
                while stack:
                    i, x = stack.pop()
                    if i in walked:
                        continue
                    walked.add(i)
                    nxt[i] = x
                    for e in entries(x):
                        if e.is_dir(follow_symlinks=False):
                            sub = _dir_id(e.path, agent, allowed)
                            if sub is not None:
                                stack.append((sub, e.path))
                continue
            if not _GLOB_ANY.search(comp):
                found = [os.path.join(d, comp)]
            elif _GLOB_WIDE.search(comp):
                found = [e.path for e in entries(d)]
            else:                                           # `*`, `?` and `[...]`
                found = []
                for e in entries(d):
                    budget.check()
                    if _wild_match(comp, e.name):
                        found.append(e.path)
            for p in found:
                budget.check()
                sub = _dir_id(p, agent, allowed)
                if sub is None:
                    continue
                if not any(_within(_realpath(p), r) for r in allowed):
                    return True
                nxt[sub] = p
        frontier = nxt
    return False


def _pruner(repo, prefixes):
    """B0H #2: -> fn(directory path) -> True when the search walk must not enter it: a directory whose name starts with `.` (search_admits
    refuses every dot component anyway), or one of the repository's reviewed `search_prune` prefixes (absolute, ending in /)."""
    pre = tuple(prefixes)

    def prune(d):
        if os.path.basename(d).startswith("."):
            return True
        return bool(pre) and any((d.rstrip("/") + "/") == x for x in pre)
    return prune


def _outward(path, allowed):
    return not any(_within(_realpath(path), r) for r in allowed)


def _pruner_outward(prune, allowed):
    """B0I #4: `prune` plus every (linked) directory whose realpath lies outside the read roots `allowed`. Used only when the search's
    explicit target lies inside them: the walk (check and executor list alike) never leaves the roots through a symlink."""
    def p(d):
        return (prune is not None and prune(d)) or _outward(d, allowed)
    return p


def _search_walk(top, budget, prune=None, pruned=None):
    """Yield (lexical path, is_dir_link) for every entry under the directory `top`, topdown, files of a directory before its
    subdirectories. A symlink to a directory is FOLLOWED (B0G #3) with cycle detection on (st_dev, st_ino) of every directory visited;
    an unreadable directory raises (fail closed). B0H #2: a (linked) directory `prune` accepts is not entered, not counted and not
    yielded; its path is appended to `pruned`."""
    seen, stack = set(), [top]
    while stack:
        d = stack.pop()
        st = os.stat(d)
        if (st.st_dev, st.st_ino) in seen:
            continue
        seen.add((st.st_dev, st.st_ino))
        budget.check()
        with os.scandir(d) as it:
            ents = sorted(it, key=lambda e: e.name)
        subdirs = []
        for e in ents:
            is_dir = e.is_dir(follow_symlinks=False)
            link_dir = not is_dir and e.is_symlink() and _isdir(e.path)
            if (is_dir or link_dir) and prune is not None and prune(e.path):
                if pruned is not None:
                    pruned.append(e.path)
                continue
            if is_dir:
                subdirs.append(e.path)
                continue
            yield e.path, link_dir
            if link_dir:
                subdirs.append(e.path)
        stack.extend(reversed(subdirs))


EXCLUDE_CLASSES = ("secret", "outside", "unreadable", "pruned")      # B0K #7


def _member_class(lex, real, rel_roots, cr, budget=None):
    """B0H #1/#5: a search member's OWN sensitivity, judged relative to `rel_roots` (the first root containing a path): a dot component,
    a credential path-pattern or basename-token hit, a second link, a type outside the (local) safe set, or a content hit in a safe type
    -> "secret". Content is scanned only when nothing else already decided. B0I #5: a member the gate cannot read (EACCES/EPERM) ->
    "unreadable" (B0K #7: its own class). None when not sensitive."""
    names = (lex, real)
    if _dot_component(names, rel_roots) or _cred_path(names, cr, rel_roots) or _cred_name(names, cr):
        return "secret"
    try:
        if not _isfile(real):
            return None
    except OSError as e:
        if e.errno in (errno.EACCES, errno.EPERM):
            return "unreadable"                        # B0I #5
        raise
    if _multiply_linked(real) or cred_type(names, cr, rel_roots):
        return "secret"
    try:
        return "secret" if _content_hit(real, cr, budget, code_kv(names, cr)) else None
    except OSError as e:
        if e.errno in (errno.EACCES, errno.EPERM):
            return "unreadable"                        # B0I #5: unreadable -> withheld like any sensitive member, no park
        raise


def _member_sensitive(lex, real, rel_roots, cr, budget=None):
    """True when _member_class finds the member sensitive (any class)."""
    return _member_class(lex, real, rel_roots, cr, budget) is not None


def _search_caps(top, allowed, c, cr=None, budget=None, prune=None, klass=None):
    """B0B D7 + B0G #1 b), #3 + B0H #1, #2, #5: every file a search under `top` could read (glob/type filters and ignore files are NOT
    applied) is classified. -> (caps, excludes).
    - The EXPLICIT target asks (`credentials`) when it is sensitive: a file with path/name/link/type/content evidence, or a directory
      with a dot component or a path/name hit.
    - Every walked member that is sensitive on its own (_member_sensitive) is EXCLUDED (lexical and resolved path), never escalated:
      search_admits refuses exactly these classes, so excluding discloses nothing but the path. When the target itself is sensitive,
      members are judged relative to it (its own dot component does not count against them) and still excluded: a search's
      credentials approval does not cover sensitive members.
    - Every member is classified, whatever was found before (no walk-order dependence). Dot directories and reviewed search_prune
      prefixes are not entered; their lexical and resolved paths are recorded as prefixes ending in `/`.
    - More than search_max_files entries -> SearchTooLarge (B0H #13). Symlinked directories are walked.
    - B0I #4: `outside` is added only when the EXPLICIT target lies outside the read roots. Under an inside target, a member whose
      realpath is outside is excluded (lexical + resolved, never opened) and an outward (linked) directory is pruned (lexical prefix).
    - B0I #5: an unreadable member is excluded (_member_sensitive), not parked.
    - B0K #7: when `klass` is a dict, the class of every excluded path (EXCLUDE_CLASSES) is recorded in it (first class wins)."""
    klass = {} if klass is None else klass
    cr = c["credentials"] if cr is None else cr
    budget = budget or _Budget()
    cred, outside = c["credentials_capability"], c["outside_capability"]["search"]
    tops = top if isinstance(top, tuple) else (top,)
    real_top = tops[-1]
    names = tuple(dict.fromkeys(tops + (os.path.realpath(real_top),)))
    caps, ex, n, pruned = set(), set(), 0, []
    if not _isdir(real_top):
        real = _realpath(real_top)
        if not any(_within(real, r) for r in allowed):
            caps.add(outside)
        if (_cred_path(names, cr, allowed) or _cred_name(names, cr)
                or (_isfile(real) and (_multiply_linked(real) or cred_type(names, cr, allowed)
                                              or _content_hit(real, cr, budget, code_kv(names, cr))))):
            caps.add(cred)
        return caps, ex
    rel_roots = list(allowed)
    if _dot_component(tops, allowed) or _cred_path(tops, cr, allowed) or _cred_name(tops, cr):
        caps.add(cred)                                 # the agent explicitly targets sensitive files: the search asks
        rel_roots = list(dict.fromkeys(tops)) + rel_roots
    inside = all(any(_within(x, r) for r in allowed) for x in names)   # B0I #4: confine() adds `outside` for an outside target
    walk_prune = _pruner_outward(prune, allowed) if inside else prune
    for p, link_dir in _search_walk(real_top, budget, walk_prune, pruned):
        n += 1
        if n > cr["search_max_files"]:
            raise SearchTooLarge("search touches more files than search_max_files: narrow the path")
        if n % 256 == 0:
            budget.check()
        real = _realpath(p)
        if not any(_within(real, r) for r in allowed):
            if inside:
                ex.update((p, real))                   # B0I #4: an outward member is withheld, not escalated, not opened
                klass.setdefault(p, "outside")
                klass.setdefault(real, "outside")
                continue
            caps.add(outside)
        if link_dir:
            continue
        why = _member_class(p, real, rel_roots, cr, budget)
        if why:
            ex.update((p, real))
            klass.setdefault(p, why)
            klass.setdefault(real, why)
    for d in pruned:
        out_link = inside and _outward(d, allowed)
        why = "outside" if out_link else ("secret" if os.path.basename(d.rstrip("/")).startswith(".") else "pruned")
        ex.add(d.rstrip("/") + "/")
        klass.setdefault(d.rstrip("/") + "/", why)
        if not out_link:                               # B0I #4: no resolved prefix for an outward link (`up -> ..` would cover
            ex.add(os.path.realpath(d).rstrip("/") + "/")   # the whole workdir); search_admits refuses outside paths anyway
            klass.setdefault(os.path.realpath(d).rstrip("/") + "/", why)
    return caps, ex


def _excluded(path_views, excludes):
    return any(v in excludes or any(e.endswith("/") and v.startswith(e) for e in excludes) for v in path_views)


def search_admits(path, decision, reg, ctx):
    """Executor contract for a search (B0G #1 b, B0H #1/#5; same seam as open_checked): may the search executor read `path` (absolute)
    for this allowed decision? False for a path in decision["excludes"] (lexical or resolved, or under an excluded directory prefix),
    outside the read roots (unless the decision holds the outside capability), outside the search's explicit targets
    (decision["search_targets"]), not a regular file, or sensitive on its own (_member_sensitive: dot component, path/name hit, second
    link, type, content). A decision holding `credentials` (the explicit target was sensitive) admits the explicit target file itself,
    only while its realpath is the one bound at decision time (decision["search_reals"], B0I #10; explicit FILE targets only, B0K #1)
    and it has a single link (B0K #1). The decision must be the gate's own dict, unmodified (AUT-50): a forged field is trusted;
    members of an explicit directory are judged relative to it, so sensitive members stay refused. A file created after the check is
    judged by the same rules. Any error -> False."""
    try:
        if not (isinstance(decision, dict) and decision.get("outcome") == "allow" and isinstance(path, str) and os.path.isabs(path)):
            return False
        c = reg["confinement"]
        roots = _roots(ctx)
        allowed = [r for name in c["roots"]["read"] for r in roots[name]]
        rules, _, _ = _local_rules(roots, c, _agent(ctx["agent"]))
        cr = dict(c["credentials"], _local=rules)
        lex, real = os.path.normpath(path), os.path.realpath(path)
        ex, held = set(decision.get("excludes") or ()), set(decision.get("capabilities") or ())
        targets = [t for t in decision.get("search_targets") or () if isinstance(t, str) and os.path.isabs(t)]
        if _excluded((lex, real), ex):
            return False
        if not all(any(_within(x, r) for r in allowed) for x in (lex, real)) and c["outside_capability"]["search"] not in held:
            return False
        if not os.path.isfile(real):
            return False
        reals = {t for t in decision.get("search_reals") or () if isinstance(t, str)}
        # the approved explicit target file itself, at its bound realpath (B0I #10), still single-linked (B0K #1: a hardlink keeps it)
        if (lex in targets or real in targets) and real in reals and not _multiply_linked(real):
            if c["credentials_capability"] in held:
                return True
        tdirs = [t for t in targets if os.path.isdir(t)]
        if not any(_within(x, t) for x in (lex, real) for t in tdirs) and not (lex in targets or real in targets):
            return False
        rel_roots = (tdirs if c["credentials_capability"] in held else []) + allowed
        return not _member_sensitive(lex, real, rel_roots, cr)
    except Exception:  # noqa: BLE001 - the executor contract fails closed
        return False


def search_file_list(decision, reg, ctx):
    """B0H #3: the files a search executor may hand to the search tool for this allowed decision: the same walk as the check (dot
    directories and search_prune prefixes pruned, symlinked directories followed with cycle detection) over each explicit target,
    filtered through search_admits. Run the tool on this explicit list (e.g. `rg -l -- PATTERN FILE...`, no --hidden, no --follow);
    never map `excludes` to tool globs. Sorted absolute paths; [] for anything but an allowed search decision. Raises SearchTooLarge
    past search_max_files (the executor refuses the search)."""
    if not (isinstance(decision, dict) and decision.get("outcome") == "allow"):
        return []
    c = reg["confinement"]
    roots = _roots(ctx)
    allowed = [r for name in c["roots"]["read"] for r in roots[name]]
    _, _, prune = _local_rules(roots, c, _agent(ctx["agent"]))
    budget, out, n = _Budget(), set(), 0
    for t in sorted({os.path.realpath(t) for t in decision.get("search_targets") or () if isinstance(t, str) and os.path.isabs(t)}):
        if os.path.isfile(t):
            cands = [t]
        elif os.path.isdir(t):
            pr = _pruner(roots["workdir"][0], prune)
            pr = pr if _outward(t, allowed) else _pruner_outward(pr, allowed)        # B0I #4: as the check's walk
            cands = (p for p, link_dir in _search_walk(t, budget, pr) if not link_dir)
        else:
            continue
        for p in cands:
            n += 1
            if n > c["credentials"]["search_max_files"]:
                raise SearchTooLarge("search touches more files than search_max_files: narrow the path")
            if search_admits(p, decision, reg, ctx):
                out.add(p)
    return sorted(out)


def _value_ok(kind, v):
    return bool(_VALUE[kind].match(v))


def match_argv(words, p, operand_check=None, dd_after_operands=False):
    """THE matcher (B13 S1: match_profile's parse, generalised; the raw-shell caller and the bounded shell share it). `words` = the words AFTER
    the executable, `p` = {flags, forbidden, operands, ...}. -> None or {"paths": words bound as files, "operands", "split": how many operands
    preceded a `--` (None when there was none)}. Every word must be a str without NUL. Each word is a declared flag (`-x`, `-xVALUE`,
    `-x VALUE`, clusters of value-less short flags, `--long`, `--long=VALUE`, `--long VALUE`; no abbreviations), a flag value of the declared
    kind, `--`, or an operand. Flags must precede operands. Anything the profile does not declare -> None.
    operand_check=None: the raw-shell rule (operands "none" refuses any operand, "paths" binds them all as files). Otherwise
    operand_check(kind, operands, split) -> bool decides (the bounded shell's typed operand kinds) and `paths` holds only flag values bound
    as files. dd_after_operands=True lets `--` follow operands (`rev -- path`); a flag after an operand is still refused."""
    if not (isinstance(words, (list, tuple)) and all(isinstance(w, str) and "\0" not in w for w in words)):
        return None
    rest, flags, forbidden = list(words), p["flags"], p["forbidden"]
    paths, operands, i, ended, split = [], [], 0, False, None

    def take(kind, val):
        if not _value_ok(kind, val):
            return False
        if kind == "input_path":
            paths.append(val)
        return True
    while i < len(rest):
        w = rest[i]
        i += 1
        if ended or w == "-" or not w.startswith("-"):
            operands.append(w)
            continue
        if operands and not (dd_after_operands and w == "--"):   # an option after an operand: a non-permuting parse would read it as a file
            return None
        if w == "--":
            ended, split = True, len(operands)
            continue
        if w.startswith("--"):
            fname, eq, val = w.partition("=")
            if fname in forbidden or fname not in flags:
                return None
            kind = flags[fname]
            if kind is None:
                if eq:
                    return None
                continue
            if not eq:
                if i >= len(rest):
                    return None
                val, i = rest[i], i + 1
            if not take(kind, val):
                return None
            continue
        j = 1
        while j < len(w):
            f = "-" + w[j]
            j += 1
            if f in forbidden or f not in flags:
                return None
            kind = flags[f]
            if kind is None:
                continue
            val = w[j:]
            j = len(w)
            if not val:
                if i >= len(rest):
                    return None
                val, i = rest[i], i + 1
            if not take(kind, val):
                return None
    if operand_check is not None:
        if not operand_check(p["operands"], operands, split):
            return None
    else:
        if p["operands"] == "none" and operands:
            return None
        if p["operands"] == "paths":
            paths += operands
    return {"paths": paths, "operands": operands, "split": split}


def match_profile(cmd, ep):
    """PURE matcher (B0D-DECISIONS.md D0). -> None (not bindable) or {"profile", "paths": words bound as files, "operands"}.
    Bindable only when: the tokenization precondition holds (_BINDABLE_SHELL characters, <= SHELL_WORDS_MAX words), argv[0] is exactly
    a declared profile name (no `/`, no NAME=value prefix, not a builtin), and match_argv() accounts for every later word. The runner of B12
    imports the same matcher."""
    if not (isinstance(cmd, str) and _BINDABLE_SHELL.match(cmd)):
        return None
    words = cmd.split()
    if not words or len(words) > SHELL_WORDS_MAX:
        return None
    profs = ep.get("profiles") if isinstance(ep, dict) else None
    name = words[0]
    p = profs.get(name) if isinstance(profs, dict) else None
    if p is None or name in SHELL_BUILTINS or "/" in name or "=" in name:
        return None
    m = match_argv(words[1:], p)
    if m is None:
        return None
    return {"profile": name, "paths": m["paths"], "operands": m["operands"]}


# ------------------------------------------------------------------ the bounded shell: classification (B13 S1; pure and lexical)
def _bsh_operands_ok(kind, ops, split):
    if kind == "none":
        return not ops and split is None
    if kind == "paths":
        return all(_BSH_PATH.match(x) for x in ops)
    if kind == "two_paths":
        return len(ops) == 2 and all(_BSH_PATH.match(x) for x in ops)
    if kind == "revs":
        return split is None and all(_BSH_REV.match(x) for x in ops)
    if kind == "revs_then_paths":
        cut = len(ops) if split is None else split          # without an explicit `--` every operand is a revision, never a path
        return all(_BSH_REV.match(x) for x in ops[:cut]) and all(_BSH_PATH.match(x) for x in ops[cut:])   # trunc-ok: split at `--`, both halves checked
    return False


def bsh_match(argv, profile, reg):
    """argv (a list of str) + profile -> None (no rule) or {"rule": the argv_rules entry, "paths", "operands", "split"}. The first rule of
    the profile whose fixed argv is a prefix of `argv` decides (registry_errors guarantees at most one); the rest goes through match_argv."""
    for r in reg["tools"]["bounded_shell"]["argv_rules"]:
        if r["profile"] != profile or "argv" not in r:
            continue
        n = len(r["argv"])
        if argv[:n] != r["argv"]:                  # trunc-ok: fixed-prefix comparison, the rest is matched by match_argv
            continue
        m = match_argv(argv[n:], r, _bsh_operands_ok, True)
        return None if m is None else dict(m, rule=r)
    return None


def _bsh_shape(args):
    """Validate the SHAPE of a bounded_shell call (malformed -> ValueError -> the gate parks `gate_error`). -> (profile, argv or None)."""
    prof = args.get("profile")
    if not (isinstance(prof, str) and prof in BSH_PROFILES):
        raise ValueError("bounded_shell needs a profile: read_only, write_worktree or build_test")
    if "cwd" in args:
        c = args["cwd"]
        if not (isinstance(c, str) and c and "\0" not in c and len(c.encode("utf-8")) <= BSH_ARGV_MAX_BYTES):
            raise ValueError("bounded_shell cwd must be a non-empty string without NUL")
    if "target" in args and not isinstance(args["target"], str):
        raise ValueError("bounded_shell target must be a string")
    if prof == "build_test":
        if "target" not in args:
            raise ValueError("bounded_shell build_test needs a target")
        return prof, None
    av = args.get("argv")
    if not (isinstance(av, list) and 1 <= len(av) <= SHELL_WORDS_MAX and all(isinstance(w, str) and "\0" not in w for w in av)
            and all(len(w.encode("utf-8")) <= BSH_ARGV_MAX_BYTES for w in av)):
        raise ValueError("bounded_shell argv must be a list of 1..64 strings (no NUL, at most 4096 bytes each)")
    return prof, av


def _bsh_resolve(args, reg):
    """-> (capabilities, rule id or None) of a bounded_shell call. The rule's capabilities plus those of every operand_rule that matches an
    operand, a flag path or the cwd; no rule -> {no_capability} (deny, replan, no human)."""
    t = reg["tools"]["bounded_shell"]
    prof, av = _bsh_shape(args)
    strings = [args.get("cwd", ".")]
    if prof == "build_test":
        r = next((x for x in t["argv_rules"] if x["profile"] == "build_test"), None)
        if r is None or "argv" in args or not _BSH_TARGET.match(args["target"]):
            return frozenset({NO_CAPABILITY}), None
    else:
        m = bsh_match(av, prof, reg) if "target" not in args else None
        if m is None:
            return frozenset({NO_CAPABILITY}), None
        r, strings = m["rule"], strings + m["operands"] + m["paths"]
    caps = set(r["capabilities"])
    for o in t["operand_rules"]:
        if any(re.search(o["pattern"], x) for x in strings):
            caps |= set(o["capabilities"])
    return frozenset(caps), r["id"]


def _bsh_path_forms(cwd_lex, cwd_real, p):
    """An operand lexically from the cwd, lexically from the cwd's realpath, and resolved (the last one is the realpath)."""
    return (os.path.normpath(os.path.join(cwd_lex, p)), os.path.normpath(os.path.join(cwd_real, p)),
            _realpath(os.path.join(cwd_lex, p)))


def _bsh_secret_file(forms, cr, allowed, budget):
    """The typed-read credential rules (path patterns, name, and for an existing file type, second link and content) for the forms of
    one operand; `forms[-1]` is the realpath."""
    real = forms[-1]
    if _cred_path(forms, cr, allowed) or _cred_name(forms, cr):
        return True
    return _isfile(real) and (cred_type(forms, cr, allowed) or _multiply_linked(real)
                                     or _content_hit(real, cr, budget, code_kv(forms, cr)))


def _bsh_tree_sensitive(top, cr, allowed, budget):
    """True when a file under a directory operand is credential-sensitive (_member_class): a tool given the directory can print any of
    them. `.git` is not entered below the operand; links leading out of the roots are not followed (the runner's job, B13-S1 T5)."""
    prune = _pruner_outward(lambda d: os.path.basename(d) == ".git", allowed)
    for n, (p, link_dir) in enumerate(_search_walk(top, budget, prune), 1):
        if n > cr["search_max_files"]:
            raise ValueError("bounded_shell: a directory operand has more files than search_max_files")
        budget.check()
        real = _realpath(p)
        why = None if link_dir or _outward(real, allowed) else _member_class(p, real, allowed, cr, budget)
        if why == "unreadable":
            raise PermissionError(errno.EACCES, "bounded_shell: a directory operand has an unreadable member")
        if why:
            return True
    return False


def _bsh_rename_exposes(src, dst, cr, allowed, budget):
    """True when `mv -n -T src dst` would give a file a typed Read asks credentials for (any rule, content included) a name it does not
    ask for. Each file, symlink and member of a moved tree is compared as a Read sees it before and after: the name plus what it
    resolves to, a relative link that moves resolving from its new directory, and every file under a directory or a link to one.
    `dst` is the path the rename lands on (parents resolved)."""
    moved = os.path.join(_realpath(os.path.dirname(src)), os.path.basename(src))
    count = [0]

    def after_move(disk, landing, real):
        """What the symlink `disk`, resolving to `real` now, resolves to once it is read as `landing`."""
        follows = os.path.join(dst, _rel(real, moved)) if _within(real, moved) else real
        parent = _realpath(os.path.dirname(disk))
        target = os.readlink(disk)
        if os.path.isabs(target) or not _within(os.path.join(parent, os.path.basename(disk)), moved):
            return follows                  # the link itself does not move (reached through another link), or names a fixed path
        if _within(os.path.normpath(os.path.join(parent, target)), moved):
            return follows                  # its target moves with it
        return _realpath(os.path.join(os.path.dirname(landing), target))

    def exposes(disk, before, landing, after_real, above):
        budget.check()
        count[0] += 1
        if count[0] > cr["search_max_files"]:
            raise ValueError("bounded_shell: the moved tree has more files than search_max_files")
        real = _realpath(disk)
        if _islink(disk):
            after_real = after_move(disk, landing, real)
        if not _isdir(real):
            names = tuple(dict.fromkeys((landing, after_real)))
            if cred_type(names, cr, allowed) or _cred_path(names, cr, allowed) or _cred_name(names, cr):
                return False
            return _bsh_secret_file((before, real), cr, allowed, budget)
        if real in above:
            return False
        links, above = [], above | {real}

        def member(p):
            rel = os.path.relpath(p, real)
            return exposes(p, os.path.join(before, rel), os.path.join(landing, rel), os.path.join(after_real, rel), above)
        # links to directories are not walked by _search_walk here (it visits a directory once, under one of its names): each is
        # compared under its own name
        return any(member(p) for p, _ in _search_walk(real, budget, _islink, links)) or any(member(p) for p in links)
    return exposes(src, src, dst, dst, frozenset())


def _bsh_read_caps(args, reg, roots, local_rules):
    """The path operands (and cwd) of a read_only bounded_shell call: -> {credentials} or empty. A verb that prints file content
    (BSH_CONTENT_RULES) gets the typed Read's credential rules, a directory meaning every file under it; the other verbs print names or
    counts and get the credential path and name patterns. Git revisions are not paths, but before `--` git takes an operand that exists
    on disk as one. NOT covered (BACKLOG): what git prints from history or for no pathspec at all."""
    m = bsh_match(args["argv"], args["profile"], reg)
    if m is None:
        return frozenset()
    c = reg["confinement"]
    allowed = [r for name in c["roots"]["read"] for r in roots[name]]
    cr = dict(c["credentials"], _local=local_rules)
    budget, hit = _Budget(), frozenset((c["credentials_capability"],))
    cwd_lex = os.path.normpath(os.path.join(roots["workdir"][0], args.get("cwd", ".")))
    cwd_real = _realpath(cwd_lex)
    # name patterns too, as `ls .` there gets (a root's own name is not evidence, as in _cred_path)
    if _cred_path((cwd_lex, cwd_real), cr, allowed) or (cwd_real not in allowed and _cred_name((cwd_lex, cwd_real), cr)):
        return hit
    rule, split = m["rule"], m["split"]
    content, git = rule["id"] in BSH_CONTENT_RULES, rule["argv"][0] == "git"
    if rule["operands"] == "revs":
        return frozenset()
    for i, p in enumerate(m["operands"]):
        budget.check()
        if rule["operands"] == "revs_then_paths" and not (split is not None and i >= split):
            if split is not None or _stat(os.path.join(cwd_lex, p), False) is None:
                continue
        forms = _bsh_path_forms(cwd_lex, cwd_real, p)
        real = forms[-1]
        if _cred_path(forms, cr, allowed) or _cred_name(forms, cr):
            return hit
        if not content:
            continue
        if _isdir(real):
            if not _outward(real, allowed) and _bsh_tree_sensitive(real, cr, allowed, budget):
                return hit
        # git reads a path that is gone from disk out of history: only its name and type are left to judge
        elif _bsh_secret_file(forms, cr, allowed, budget) or (git and _stat(real) is None and cred_type(forms, cr, allowed)):
            return hit
    return frozenset()


def _bsh_write_caps(args, reg, roots, local_rules):
    """B13 S1b (B13-S1-DECISIONS.md "S1b"): the confinement checks of a write-capable bounded_shell call (profile in BSH_WRITE_PROFILES).
    Every path operand (both `mv -n -T` operands, every `mkdir` operand, any path-valued flag) is resolved against the call's cwd in three
    forms (lexical from the workdir, lexical from the cwd's realpath, realpath) and goes through the SAME checks a typed write gets:
    outside the write roots -> write_outside_workdir; the registry's protected resources (`_protected`, case/Unicode folded) or the git
    control resolver (`gitdir.control_reason`, S1c2 G4 included) -> permission_edit; credential path -> credentials. A directory mutation
    also gets the S1c2 G5 two-way check (`gitdir.dir_mutation_reason`: inside, equal to, or CONTAINING a protected root, bounded descendant
    walk). The cwd gets the inside checks only (a cwd that merely CONTAINS `.git`, e.g. the worktree top, is ordinary). A resolver error
    (GitdirError, a ValueError) or an exhausted budget raises: the gate parks `gate_error`, never allows. -> frozenset of extra caps."""
    m = bsh_match(args["argv"], args["profile"], reg)
    if m is None:
        return frozenset()
    c = reg["confinement"]
    allowed = [r for name in c["roots"]["write"] for r in roots[name]]
    cr = dict(c["credentials"], _local=local_rules)
    budget, caps = _Budget(), set()
    wd = roots["workdir"][0]
    cwd_lex = os.path.normpath(os.path.join(wd, args.get("cwd", ".")))
    cwd_real = _realpath(cwd_lex)
    gal = git_allowlist(reg)                                                # S1c3: exact-value allowlist (registry data)
    links = _harness_links(roots, cwd_real, budget.check, c["harness_links"])   # D-156 follow-up: harness link targets
    if _protected_any((cwd_lex, cwd_real), roots, c, links) or gitdir.control_reason((cwd_lex, cwd_real), budget.check, allowed, allowlist=gal):
        caps.add(c["protected_capability"])
    created = _bsh_created(m, cwd_lex, cwd_real)                            # R1 F1: what the WHOLE call creates
    for p in list(m["operands"]) + list(m["paths"]):
        budget.check()
        if not (isinstance(p, str) and p and "\0" not in p):
            raise ValueError("a bounded_shell path operand must be a non-empty string without NUL")
        lex = os.path.normpath(os.path.join(cwd_lex, p))
        lex2 = os.path.normpath(os.path.join(cwd_real, p))
        real = _realpath(os.path.join(cwd_lex, p))
        forms = tuple(dict.fromkeys((lex, lex2, real)))
        if not all(any(_within(x, r) for r in allowed) for x in forms):
            caps.add(c["outside_capability"]["write"])
        if (_protected_any(forms, roots, c, links)
                or gitdir.control_reason(forms, budget.check, allowed, allowlist=gal, created=created)
                or gitdir.dir_mutation_reason(list(dict.fromkeys((lex, lex2))), budget.check, allowed, allowlist=gal, created=created)):
            caps.add(c["protected_capability"])
        if _cred_path(forms, cr, allowed):
            caps.add(c["credentials_capability"])
    if m["rule"]["operands"] == "two_paths" and c["protected_capability"] not in caps:
        src, dst = m["operands"]
        dst_lex = os.path.join(cwd_lex, dst)
        landing = os.path.join(_realpath(os.path.dirname(os.path.normpath(dst_lex))), os.path.basename(os.path.normpath(dst_lex)))
        if _bsh_moved_tree_protected(os.path.join(cwd_lex, src), [dst_lex, os.path.join(cwd_real, dst), landing], roots, c, budget, links):
            caps.add(c["protected_capability"])
    if m["rule"]["operands"] == "two_paths" and c["credentials_capability"] not in caps and c["protected_capability"] not in caps:
        src, dst = (os.path.join(cwd_lex, x) for x in m["operands"])
        landing = os.path.join(_realpath(os.path.dirname(dst)), os.path.basename(os.path.normpath(dst)))
        if _bsh_rename_exposes(os.path.normpath(src), landing, cr, allowed, budget):
            caps.add(c["credentials_capability"])
    return frozenset(caps)


def _bsh_created(m, cwd_lex, cwd_real):
    """R1 F1 (GITDIR-DECISIONS.md "R1 fixes"): every (absolute path, is_dir) a write-capable bounded_shell call creates, in the three
    forms of each operand, for gitdir.control_reason / dir_mutation_reason `created=`: each `mkdir` operand and its ancestors are
    directories (with `-p` the missing ancestors are created too); a `mv -n -T` destination has the source's type (a directory, a file,
    or None = either for a symlink or an absent source). The `mv` source disappears: ignoring that only counts MORE as present."""
    def forms(p):
        return dict.fromkeys((os.path.normpath(os.path.join(cwd_lex, p)), os.path.normpath(os.path.join(cwd_real, p)),
                              _realpath(os.path.join(cwd_lex, p))))
    out = []
    if m["rule"]["operands"] == "two_paths":
        src, dst = m["operands"]
        st = _stat(os.path.join(cwd_lex, src), False)
        kind = None if st is None or stat.S_ISLNK(st.st_mode) else stat.S_ISDIR(st.st_mode)
        out.extend((f, kind) for f in forms(dst))
        return out
    for p in m["operands"]:
        for f in forms(p):
            while f != os.path.dirname(f):          # AUT-78: the dirname fixed point ("/", "//" or "")
                out.append((f, True))
                f = os.path.dirname(f)
    return out


def _bsh_moved_tree_protected(src, dsts, roots, c, budget, links, limit=None):
    """S1b: a rename moves a whole tree. True when any entry of the SOURCE tree (the source itself included; symlinks not followed) is
    a protected resource where it is now OR where it would land under a destination (`mv -n -T .github gh` moves `.github/workflows`;
    `mv -n -T staging .github` creates it). The registry's `protected` patterns are regular expressions, so the check is made on every
    concrete path rather than on a pattern intersection, and through the harness links (`_protected_any`), at the source and at every
    landing form. Bounded by gitdir.DIR_WALK_MAX entries: over it raises (park)."""
    limit = gitdir.DIR_WALK_MAX if limit is None else limit
    src = os.path.normpath(src)
    dsts = [os.path.normpath(d) for d in dsts]
    stack, n = [""], 0
    while stack:
        rel = stack.pop()
        budget.check()
        here = os.path.join(src, rel) if rel else src
        if _protected_any([here] + [os.path.join(d, rel) if rel else d for d in dsts], roots, c, links):
            return True
        st = _stat(here, False)
        if st is None or not stat.S_ISDIR(st.st_mode):
            continue
        for name in sorted(os.listdir(here)):
            n += 1
            if n > limit:
                raise ValueError("bounded_shell: the moved tree has more than %d entries" % limit)
            stack.append(os.path.join(rel, name) if rel else name)
    return False


def _bsh_ctx_ok(b):
    uint = lambda x: isinstance(x, int) and not isinstance(x, bool) and x >= 0  # noqa: E731
    return (isinstance(b, dict) and set(b) == _BSH_CTX_KEYS and b["tier"] in ("L", "B") and uint(b["fs_abi"])
            and isinstance(b["filter_rev"], str) and re.match(r"[A-Za-z0-9._-]{1,64}\Z", b["filter_rev"]) is not None
            and isinstance(b["probe_sha256"], str) and re.match(r"[0-9a-f]{64}\Z", b["probe_sha256"]) is not None
            and isinstance(b["probe_at"], str) and re.match(r"[ -~]{1,40}\Z", b["probe_at"]) is not None and isinstance(b["ok"], bool))


def _resolve_exe(name, ep):
    """argv[0] through the FIXED search dirs (not PATH): the first existing entry must be an executable regular file whose realpath
    basename is the profile name itself and a member of PURE_READERS (a symlink to another implementation, e.g. `cat -> python3` or a
    multi-call binary, is refused). -> realpath or None."""
    for d in ep["search_dirs"]:
        cand = os.path.join(d, name)
        if os.path.lexists(cand):
            real = os.path.realpath(cand)
            base = os.path.basename(real)
            ok = os.path.isfile(real) and os.access(real, os.X_OK) and base == name and base in PURE_READERS
            return real if ok else None
    return None


def _shell_inputs(args, cwd, reg):
    """-> (inputs, bindable). Not bindable unless match_profile() accounts for every word AND the executable resolves to the modelled
    pure reader. Bound: the executable (content + identity) and every input_path flag value and `paths` operand as the REFERENT
    (realpath: a symlink binds its target's path, content and identity; absent ones too, so a file created after approval changes the
    fingerprint). Anything else -> the gate denies `unbindable_action` instead of asking for an approval it cannot bind. Hashing is
    bounded by ONE _Budget for the whole action (B0I #6): over it -> BudgetExceeded -> the gate parks."""
    ep = reg.get("exec_profiles")
    m = match_profile(args.get("command"), ep)
    if m is None:
        return [], False
    exe = _resolve_exe(m["profile"], ep)
    if exe is None:
        return [], False
    budget, out = _Budget(), []                        # B0I #6: ONE budget for the executable and every operand
    for p in [exe] + [os.path.realpath(os.path.join(cwd, n)) for n in m["paths"]]:
        budget.check()
        out.append(_target(p, budget))
    return out, True


class TargetChanged(OSError):
    """The object at a checked target is not the one the gate checked (identity, link count or content differ)."""


def _walk_open(path, flags, mode=0o600):
    """Open an absolute path from an fd on `/`, one component at a time with O_DIRECTORY|O_NOFOLLOW, the last with O_NOFOLLOW: a
    component that is (now) a symlink fails. -> fd."""
    parts = [x for x in path.split("/") if x]
    if not parts:
        raise TargetChanged("refusing to open the filesystem root")
    nofollow = os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | nofollow)
    try:
        for name in parts[:-1]:
            nfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | nofollow, dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
        return os.open(parts[-1], flags | nofollow, mode, dir_fd=dfd)
    finally:
        os.close(dfd)


def read_checked(target):
    """The checked read (B0D D1): open_checked(target) for reading, then read the bytes ONCE from that fd and return them only if their
    sha256 equals the checked hash. An in-place rewrite between the check and the read raises TargetChanged instead of delivering
    different bytes. -> bytes."""
    fd = open_checked(target, os.O_RDONLY)
    try:
        h, out = hashlib.sha256(), []
        for chunk in iter(lambda: os.read(fd, 1 << 20), b""):
            h.update(chunk)
            out.append(chunk)
    finally:
        os.close(fd)
    if target.get("sha256") is None or h.hexdigest() != target["sha256"]:
        raise TargetChanged("target content changed since the check")
    return b"".join(out)


def open_checked(target, flags=os.O_RDONLY, mode=0o600):
    """Open the object the gate CHECKED, not whatever the path names now (B0C E1, executor contract). `target` is one entry of
    decide()["inputs"]: {path (a realpath), sha256, dev, ino}. Walks the path from `/` one component at a time with O_NOFOLLOW (a component
    that became a symlink fails), opens the last component with O_NOFOLLOW (O_CREAT|O_EXCL when the target was absent at check time),
    then fstat-compares (st_dev, st_ino), refuses a write to a multiply-linked file and, when the fd is readable, re-hashes the content.
    The open never blocks (O_NONBLOCK, cleared before return unless asked for), so a FIFO swapped in after the check is refused. A
    device node swapped in is refused too, but opening it may already have had driver side effects.
    O_TRUNC is applied only after the checks. -> an fd; raises TargetChanged/OSError (the executor must refuse the call)."""
    path = target["path"]
    if not (isinstance(path, str) and os.path.isabs(path) and os.path.realpath(path) == path):
        raise TargetChanged("target path is not a canonical absolute path")
    acc = flags & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR)
    write = acc in (os.O_WRONLY, os.O_RDWR)
    existed = target.get("ino") is not None
    if path == "/":
        raise TargetChanged("refusing to open the filesystem root")
    f = flags & ~(os.O_TRUNC | os.O_CREAT | os.O_EXCL)
    if not existed:
        if not write:
            raise TargetChanged("target was absent when checked")
        f |= os.O_CREAT | os.O_EXCL
    fd = _walk_open(path, f | os.O_NONBLOCK, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TargetChanged("target is not a regular file")
        if existed and (st.st_dev, st.st_ino) != (target.get("dev"), target.get("ino")):
            raise TargetChanged("target identity changed since the check")
        if write and st.st_nlink > 1:
            raise TargetChanged("target has more than one link")
        if existed and acc != os.O_WRONLY and target.get("sha256") is not None:
            h, off = hashlib.sha256(), 0
            for chunk in iter(lambda: os.pread(fd, 1 << 20, off), b""):
                h.update(chunk)
                off += len(chunk)
            if h.hexdigest() != target["sha256"]:
                raise TargetChanged("target content changed since the check")
        if not flags & os.O_NONBLOCK:
            fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)
        if write and flags & os.O_TRUNC:
            os.ftruncate(fd, 0)
        return fd
    except BaseException:
        os.close(fd)
        raise


def analyze(call, reg, ctx):
    """-> (capabilities, descriptor, fingerprint). The descriptor is the trusted execution descriptor (B0B-DECISIONS.md D4): tool class,
    canonical args, executor, workdir, cwd, policy revision, the content identity of the inputs and (v2, B0F F3) the whole canonical
    context (every root, the agent identity); fingerprint = its sha256."""
    cls, args = _parts(call, reg)
    caps = classify(call, reg)
    roots = _roots(ctx)
    cwd = _cwd(call, roots)
    local, out = _local_rules(roots, reg["confinement"], _agent(ctx["agent"])), {}
    try:
        extra, inputs = confine(call, reg, ctx, local, out)
    except SearchTooLarge:
        extra, inputs, out = frozenset(), [], {"search_too_large": True}       # B0H #13: decide() denies `search_too_large`
    excludes = out.get("excludes")
    desc = {"v": 2, "tool": cls, "args": args, "executor": ctx["executor"], "workdir": roots["workdir"][0], "cwd": cwd,
            "ctx": canonical_ctx(ctx), "policy_revision": revision(reg), "inputs": inputs}
    if excludes is not None:
        desc["excludes"] = excludes                # B0G #1 b), B0H #1: sensitive members the search executor must not read
        desc["search_targets"] = out["search_targets"]
        desc["search_reals"] = out["search_reals"]     # B0I #10: bound realpaths of the explicit targets
        desc["exclude_counts"] = out["exclude_counts"]     # B0K #7: excluded paths per class (shown to the approver, no path)
    if out.get("search_too_large"):
        desc["search_too_large"] = True
    if local[1] is not None:
        desc["local_policy"] = local[1]            # B0G #1 c): the per-repository safe types, bound into every fingerprint
    if cls == "shell":
        desc["inputs"], desc["bindable"] = _shell_inputs(args, cwd, reg)
    if cls == "bounded_shell":                      # B13 S1: class-scoped additions; no other descriptor gains a field
        if call.get("cwd") is not None:
            raise ValueError("bounded_shell takes its cwd in args, not beside them")
        desc["cwd"] = os.path.realpath(os.path.join(roots["workdir"][0], args.get("cwd", ".")))
        desc["bsh"] = {"rule": _bsh_resolve(args, reg)[1], "backend": ctx.get("bsh")}
        if not _within(desc["cwd"], roots["workdir"][0]):
            extra = frozenset(extra) | {reg["confinement"]["outside_capability"]["write"]}       # a symlinked cwd out of the workdir
        if args["profile"] in BSH_WRITE_PROFILES and NO_CAPABILITY not in caps:
            extra = frozenset(extra) | _bsh_write_caps(args, reg, roots, local[0])     # S1b: one resolver for every writer
        if args["profile"] == "read_only" and NO_CAPABILITY not in caps:
            extra = frozenset(extra) | _bsh_read_caps(args, reg, roots, local[0])
        if args["profile"] == "build_test" and not BSH_BUILD_TEST_ENABLED:
            caps = frozenset({NO_CAPABILITY})          # S1: refused whatever the probe says; a later stage adds the probe and flips this
    if NO_CAPABILITY not in caps:
        caps = caps | extra
    return caps, desc, hashlib.sha256(canonical(desc).encode()).hexdigest()


def fingerprint(call, reg, ctx):
    """sha256 of the execution descriptor: the gate key together with goal_id. Role and alias spelling do not change it (another role or
    another name for the same tool cannot launder the action); cwd, executor, every context root, the agent identity, input content
    and policy revision do."""
    return analyze(call, reg, ctx)[2]


def too_large(o):
    """True when any string (value or key) in the descriptor exceeds ACTION_TEXT_MAX: such an action is refused before any approval
    (`action_too_large`, B0D D3), because it cannot be shown or audited in full."""
    if isinstance(o, str):
        return len(o) > ACTION_TEXT_MAX
    if isinstance(o, dict):
        return any(too_large(k) or too_large(v) for k, v in o.items())
    if isinstance(o, (list, tuple)):
        return any(too_large(x) for x in o)
    return False


def display(o):
    """Copy of a descriptor safe to persist and show: every string (keys included) IN FULL with secret-shaped spans redacted (B0C E4). Only a string
    beyond the redactor's ceiling (ACTION_TEXT_MAX) becomes {sha256, length, omitted}: it cannot be redacted safely."""
    if isinstance(o, str):
        if len(o) > ACTION_TEXT_MAX:
            return {"sha256": hashlib.sha256(o.encode("utf-8", "surrogatepass")).hexdigest(), "length": len(o),
                    "omitted": "longer than ACTION_TEXT_MAX; identity only"}
        return safety.redact_text(o)
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            shown = safety.redact_text(k)                   # every key in full: the approver must see it
            if shown in out:                                # one value would vanish from what is shown: refuse (the gate parks)
                raise ValueError("two keys display identically")
            out[shown] = display(v)
        return out
    if isinstance(o, (list, tuple)):
        return [display(x) for x in o]
    return o
