#!/usr/bin/env python3
"""Nag-cost measurement for the credential rule (docs/autonomy/B0F-DECISIONS.md F2): how many files of a tree would need the
`credentials` grant for a `Read`, using the PRODUCTION classifier (autonomy_policy.confine) of the kit at --kit.

Usage: scripts/credential_nag.py [--kit DIR] [--tree DIR] [--agent-config DIR] [--search] [--json]
  --kit   kit whose core/autonomy_policy.py and core/data/capabilities.json are used (default: this checkout); pass an export of an
          older revision to compare rules
  --tree  git checkout to measure (default: this checkout); only TRACKED regular files are counted (`git ls-files`)
  --agent-config  directory used as the agent_config root (B0G #1 c: a `credential-safe-types.json` there extends the safe types for
          the tree, exactly as the gate reads it); default: none
  --search  also measure SEARCHES (B0H #1): a `Grep` of the tree root and of every top-level tracked directory, reporting how many
          need `credentials` (ask a human), how many are refused/parked (an error: too many files, over budget), and how many files
          each excludes
Read-only: it opens files to classify them and writes nothing."""
import collections, json, os, subprocess, sys


def main(argv):
    def opt(name, default):
        return argv[argv.index(name) + 1] if name in argv and argv.index(name) + 1 < len(argv) else default
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    kit, tree = os.path.realpath(opt("--kit", here)), os.path.realpath(opt("--tree", here))
    sys.path.insert(0, kit)
    from core import autonomy_policy as pol
    reg = pol.load_registry(os.path.join(kit, "core", "data", "capabilities.json"))
    cfg = opt("--agent-config", None)
    ctx = {"executor": "nag-measure", "workdir": tree,
           "roots": {"log": [], "checkpoint": [], "agent_config": [os.path.realpath(cfg)] if cfg else []}}
    if "evidence" in getattr(pol, "ROOT_NAMES", ()):
        ctx["roots"]["evidence"] = []                     # H1: no evidence store in a measurement run
    if hasattr(pol, "CTX_BOUND"):
        ctx["agent"] = {"uid": 65534, "gids": [65534]}
    files = subprocess.run(["git", "-C", tree, "ls-files", "-z"], capture_output=True, check=True).stdout.decode().split("\0")
    files = [f for f in files if f and os.path.isfile(os.path.join(tree, f)) and not os.path.islink(os.path.join(tree, f))]
    hits, kinds = [], collections.Counter()
    for f in files:
        caps = pol.confine({"tool": "Read", "args": {"file_path": f}}, reg, ctx)[0]
        if reg["confinement"]["credentials_capability"] in caps:
            hits.append(f)
            base = os.path.basename(f)
            if any(p.startswith(".") for p in f.split("/")):
                kinds["dotfile/dot-dir"] += 1
            elif "." not in base:
                kinds["no extension"] += 1
            else:
                kinds["." + base.rsplit(".", 1)[1].lower()] += 1
    out = {"kit": kit, "tree": tree, "files": len(files), "credential_sensitive": len(hits),
           "percent": round(100.0 * len(hits) / max(len(files), 1), 1), "by_kind": dict(kinds.most_common())}
    if "--search" in argv:
        dirs = ["."] + sorted({f.split("/", 1)[0] for f in files if "/" in f})
        res = {}
        for d in dirs:
            o = {}
            try:
                caps = pol.confine({"tool": "Grep", "args": {"pattern": "x", "path": d}}, reg, ctx, None, o)[0]
                res[d] = "asks" if reg["confinement"]["credentials_capability"] in caps else "ok excludes=%d" % len(set(o.get("excludes") or ()))
            except ValueError as e:
                res[d] = "error " + type(e).__name__
        out["searches"] = res
        out["searches_asking"] = sum(1 for v in res.values() if v == "asks")
        out["searches_error"] = sum(1 for v in res.values() if v.startswith("error"))
    if "--json" in argv:
        out["paths"] = hits
        print(json.dumps(out, indent=1, sort_keys=True))
    else:
        print("%(credential_sensitive)d of %(files)d tracked files (%(percent)s%%) need `credentials` for Read" % out)
        print("by kind: " + ", ".join("%s %d" % kv for kv in kinds.most_common()))
        if "searches" in out:
            print("searches: %d of %d ask, %d error: " % (out["searches_asking"], len(out["searches"]), out["searches_error"])
                  + ", ".join("%s %s" % kv for kv in sorted(out["searches"].items())))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
