"""Strict argv validation for EVERY bin/ tool (F15). stdlib only, leaf module.

A destructive command must never act on a half-understood command line. Before a tool does anything, `enforce(tool)` checks argv
against the tool's declared flag spec and exits 2 (usage) with a value-free message on:
  - a missing operand for a valued flag (end of argv, or the next token is itself a known flag): `gc --yes --keep-last 0 --older-than`
  - an unknown `--flag` (any token starting with `--` that is not declared; `--` ends option parsing; single-dash tokens, including a
    lone `-`, are positionals, except the declared short flags)
  - a valued flag given twice (unless declared repeatable)
The spec lives in SPECS (one place); tests/test_kitp22.py regenerates the flag list from each tool's own usage text and fails when the
two disagree, so the spec cannot silently drift from the documented interface. Messages name the flag, never an operand value."""
import sys

from core import safety


class UsageError(Exception):
    pass


def _spec(valued="", flags="", multi="", short="", per_cmd=None, glob=""):
    return {"valued": set(valued.split()), "flags": set(flags.split()), "multi": set(multi.split()), "short": set(short.split()),
            "per_cmd": per_cmd, "global": set(glob.split())}


_CFG = "--config --org --team --project"
SPECS = {
    "kit-audit": _spec("--state-dir --keep-days --config", "--strict --json --yes --dry-run", short="-n"),
    "kit-bsh": _spec("--request", "--tier"),
    "kit-bench": _spec("--cases --out --solver --root --adapter --tier --model --provider", "--keep --real", multi="--only"),
    "kit-calibrate": _spec("--records --traces --prices --out"),
    "kit-config": _spec("--org --team --project --out --config --provider --model --cost --sandbox --report --pass-rate", "--explain --in-place"),
    "kit-conformance": _spec("--generic-mapping", "--verbose", multi="--adapter"),
    "kit-cost": _spec("--provider --model --trace --record --tokens --on --catalog", "--json --list --allow-partial"),
    "kit-eval": _spec("--config --tier --cases --only --out --suite --workdir-root", "--dry-run"),
    "kit-gate-audit": _spec("", "--json --strict"),
    "kit-gated-run": _spec("--workdir --model --hook --prompt --prompt-file --tools --max-turns --timeout --hook-timeout --cli",
                           multi="--plugin-dir"),
    "kit-gate": _spec("--config --org --team --project --tier --model --adapter --state-dir --suite --passed --total --out --finished", "--json"),
    "kit-hook-deny-tools": _spec("--config --exit-style --fail-mode"),
    "kit-hook-secret-scan": _spec("--mode --exit-style --fail-mode"),
    "kit-hook-test": _spec("--exit-style --fail-mode --timeout --state-dir", "--json"),
    "kit-import": _spec("--format --config --out --importers-dir --reasons"),
    "kit-init": _spec("--dir --template --adapter", "--force"),
    "kit-kpi": _spec("--records --state --sources --out --log-dir --checkpoint-dir", "--json --include-synthetic --outcome --selftest --wait-report"),
    "kit-shadow": _spec("--out --profiles --max-files --max-calls --max-seconds --since --until --progress-every", "--classification-only --no-classification-only --fsync --no-fsync --bash-coverage", multi="--transcripts --extra-read-root"),
    "kit-sim": _spec("--out --seed --n --days --scenario --calibration"),
    "kit-tier-smoke": _spec("--config", "--dry-run --selftest"),
    "kit-trace": _spec("--adapter --mapping --out --dir --checkpoint-dir", "--summary-only --json"),
    "kit-trace-summary": _spec("--stall-s", "--json"),
    "kit-validate-record": _spec("--out --upgrade", "--summary"),
    "kit-validate-report": _spec("--name"),
    "mock-agent": _spec("--scenario --profile --case --workdir --brief --tier --session-id --transcript-dir --state-file --name --model --report-path",
                        "--resume"),
    "kit-run": _spec(
        "--state-dir --config --org --team --project --adapter --cwd --task-file --tier --model --provider --sandbox --timeout --est-tokens "
        "--log-dir --older-than --keep-last --max-bytes --interval --max-iterations --settle-timeout",
        "--json --wait --restart --loop --yes --dry-run --prune-records --legacy-exit", multi="--after --var",
        glob="--state-dir --config --org --team --project --legacy-exit",
        per_cmd={"start": "--adapter --cwd --task-file --tier --model --provider --sandbox --timeout --after --est-tokens --var --log-dir --wait --json",
                 "send": "--timeout --wait --json", "status": "--json", "list": "--json", "wait": "--timeout --json",
                 "cancel": "--settle-timeout --json", "recover": "--restart --loop --interval --max-iterations",
                 "gc": "--older-than --keep-last --max-bytes --yes --dry-run --prune-records --json"}),
}
HELP = {"--help", "-h"}


def _walk(argv, sp):
    """-> (list of (flag, operand-or-None) in order, [positionals]). Raises UsageError on a missing operand / duplicate valued flag."""
    known = sp["valued"] | sp["flags"] | sp["multi"] | sp["short"] | HELP
    valued = sp["valued"] | sp["multi"]
    seen, items, pos = set(), [], []
    i = 0
    while i < len(argv):
        t = argv[i]
        if t == "--":
            pos.extend(argv[i + 1:])
            break
        if t in valued or t in sp["short"]:
            if i + 1 >= len(argv) or argv[i + 1] in known - {"-n"}:
                raise UsageError("flag %s needs a value" % safety.redact_identifier(t))
            if t in seen and t not in sp["multi"]:
                raise UsageError("flag %s given more than once" % safety.redact_identifier(t))
            seen.add(t)
            items.append((t, argv[i + 1]))
            i += 2
            continue
        if t.startswith("--") and len(t) > 2:
            items.append((t, None))
        else:
            pos.append(t)
        i += 1
    return items, pos


def check(tool, argv):
    """Validate argv for `tool` (raises UsageError). Pure: no side effects."""
    sp = SPECS[tool]
    if any(a in HELP for a in argv[:1]):    # trunc-ok: argv list, not text
        return
    items, pos = _walk(argv, sp)
    allowed = sp["valued"] | sp["flags"] | sp["multi"] | sp["short"] | HELP
    if sp["per_cmd"] is not None:
        cmd = pos[0] if pos else None
        cmd_ok = set(sp["per_cmd"].get(cmd, "").split()) | sp["global"] if cmd in sp["per_cmd"] else None
        if cmd_ok is not None:
            allowed = cmd_ok | HELP
    for f, _ in items:
        if f not in allowed:
            raise UsageError("unknown flag %s" % safety.redact_identifier(f))


def enforce(tool, argv=None):
    """Call before doing anything: exit 2 with a one-line value-free message on a malformed command line."""
    argv = sys.argv[1:] if argv is None else argv
    try:
        check(tool, argv)
    except UsageError as ex:
        print("%s: usage error: %s (see --help); nothing was done" % (tool, ex), file=sys.stderr)
        raise SystemExit(2)
