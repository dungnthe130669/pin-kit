"""Vendor-neutral KPI core (metric definitions: the comments and render() captions below). Read-only, stdlib only.

Computes per-run KPIs (one "run" = one named agent run) from <state>/{reports,briefs,<name>.json}. External data is a plugin passed as `sources`
(object with session_models() -> {session_id: Counter(model)}, tokens_by_lane() -> any (per-run token totals; method name kept for plugin compatibility),
cost_rows() -> iterable of {caller, est_cost_usd, price_verified}). Anything a source cannot provide is
printed as UNAVAILABLE, never guessed. External-data plugins live in deployments/<name>/."""
import collections, datetime, glob, json, os, re, statistics, subprocess


class NoSources:
    """Default plugin: nothing available -> UNAVAILABLE in the report."""
    def session_models(self):
        raise LookupError("no model source")

    def tokens_by_lane(self):
        raise LookupError("no token source")

    def cost_rows(self):
        raise LookupError("no cost source")


WORDS = re.compile(r"correction|wrong|UNVERIFIED|BLOCKED", re.I)


def week(ts):
    y, w, _ = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isocalendar()
    return f"{y}-W{w:02d}"


def pct(vals, p):
    s = sorted(vals)
    return s[min(len(s) - 1, int(round(p * (len(s) - 1))))]


def load_json(path):
    try:
        return json.load(open(path))
    except Exception:
        return None


def load_reports(state):
    rep = {}  # name -> (status, mtime, text)
    for f in glob.glob(f"{state}/reports/*.json"):
        name = os.path.basename(f)[:-5]
        d = load_json(f)
        txt = open(f, errors="replace").read()
        st = d.get("status") if isinstance(d, dict) else None
        rep[name] = ((st or "unknown").lower(), os.path.getmtime(f), txt)
    for f in glob.glob(f"{state}/reports/*.md"):
        name = os.path.basename(f)[:-3]
        txt = open(f, errors="replace").read()
        if name in rep:
            rep[name] = (rep[name][0], rep[name][1], rep[name][2] + "\n" + txt)
            continue
        lines = [l for l in txt.splitlines() if l.strip()]
        st = "unknown"
        if lines:
            if re.search(r"\bBLOCKED\b", lines[-1]):
                st = "blocked"
            elif re.search(r"\bDONE\b", lines[-1]):
                st = "done"
        rep[name] = (st, os.path.getmtime(f), txt)
    return rep


def collect(state, sources=None):
    sources = sources or NoSources()
    R = {}
    rep = load_reports(state)
    # 1 outcomes per week
    wk = collections.defaultdict(collections.Counter)
    for n, (st, mt, _) in rep.items():
        wk[week(mt)][st] += 1
    R["outcomes"] = {w: dict(c) for w, c in sorted(wk.items())}
    tot = collections.Counter(st for st, _, _ in rep.values())
    R["outcome_total"] = dict(tot)
    R["n_reports"] = len(rep)
    # 3 brief reuse / orphans
    bdirs = {os.path.basename(d.rstrip("/")): d for d in glob.glob(f"{state}/briefs/*") if os.path.isdir(d)}
    multi = {n: len(os.listdir(d)) for n, d in bdirs.items() if len(os.listdir(d)) > 1}
    R["n_briefs"] = len(bdirs)
    R["briefs_reused"] = len(multi)
    R["briefs_no_report"] = sorted(set(bdirs) - set(rep))
    R["reports_no_brief"] = len(set(rep) - set(bdirs))
    R["reports_no_terminal"] = sum(1 for st, _, _ in rep.values() if st not in ("done", "blocked", "failed", "partial"))
    # 4 wall time: first brief file mtime -> report mtime
    wt = collections.defaultdict(list)
    for n, (st, mt, _) in rep.items():
        if n in bdirs:
            files = [os.path.join(bdirs[n], x) for x in os.listdir(bdirs[n])]
            if files:
                d = mt - min(os.path.getmtime(x) for x in files)
                if 0 <= d < 86400 * 3:
                    wt[week(mt)].append(d / 60)
    R["wall_min"] = {w: (len(v), round(statistics.median(v), 1), round(pct(v, 0.9), 1)) for w, v in sorted(wt.items())}
    allw = [x for v in wt.values() for x in v]
    R["wall_all"] = (len(allw), round(statistics.median(allw), 1), round(pct(allw, 0.9), 1)) if allw else None
    R["wall_note"] = "brief mtime may be rewritten on resume; >3d spans dropped"
    # 2 tier requested vs ran (usage source, session_id join); 5 token totals per run
    states = {}
    for f in glob.glob(f"{state}/*.json"):
        d = load_json(f)
        if isinstance(d, dict) and d.get("session_id"):
            states[os.path.basename(f)[:-5]] = d
    R["n_state"] = len(states)
    R["usage_label"] = getattr(sources, "label", "usage data")
    tw = collections.defaultdict(lambda: [0, 0])
    for n, d in states.items():
        tw[week(os.path.getmtime(f"{state}/{n}.json"))][0 if d.get("tier") else 1] += 1
    R["tier_field_by_week"] = {w: {"with_tier": a, "no_tier": b} for w, (a, b) in sorted(tw.items())}
    with_tier = {n: d for n, d in states.items() if d.get("tier")}
    R["n_state_tier"] = len(with_tier)
    R["tier_dist"] = dict(collections.Counter(d["tier"] for d in with_tier.values()))
    # model -> tier mapping is deployment/adapter data, injected by the sources plugin as tier_of_model(model) -> tier|None;
    # without it the requested-tier-vs-ran check is UNAVAILABLE (core knows no model family names)
    tier_of = getattr(sources, "tier_of_model", None)
    mism = checked = nodata = 0
    mism_ex = collections.Counter()
    ver = collections.Counter()
    try:
        models = collections.defaultdict(collections.Counter)
        for sid, c in sources.session_models().items():
            for m, n in c.items():
                if m and m != "<synthetic>":
                    models[sid][m] += n
        for n, d in with_tier.items():
            mc = models.get(d["session_id"])
            if not mc:
                nodata += 1
                continue
            top = mc.most_common(1)[0][0]
            if tier_of is None:
                continue
            checked += 1
            ver[top] += 1
            if tier_of(top) != d["tier"]:
                mism += 1
                mism_ex[(d["tier"], top)] += 1
        R["tier_check"] = {"unavailable": None if tier_of is not None else "sources plugin has no tier_of_model(model) mapping",
                           "checked": checked, "mismatch": mism, "no_usage_rows": nodata,
                           "mismatch_pairs": {f"{a}->{b}": c for (a, b), c in mism_ex.most_common(6)},
                           "ran_models": dict(ver.most_common(6))}
        # no-tier runs: model that ran (requested tier UNAVAILABLE)
        nt = collections.Counter()
        for n, d in states.items():
            if not d.get("tier") and models.get(d["session_id"]):
                nt[models[d["session_id"]].most_common(1)[0][0]] += 1
        R["notier_ran"] = dict(nt.most_common(6))
        R["tokens_by_lane"] = sources.tokens_by_lane()
    except Exception as e:
        R["tier_check"] = f"UNAVAILABLE ({type(e).__name__})"
        R["tokens_by_lane"] = "UNAVAILABLE"
    # 5 cost: external call rows whose caller == a run name (dict key names kept for output compatibility)
    cost = collections.Counter()
    n_call = n_match = 0
    names = set(rep) | set(states)
    try:
        for r in sources.cost_rows():
            n_call += 1
            if r.get("caller") in names:
                n_match += 1
                cost["usd"] += r.get("est_cost_usd") or 0
                cost["unverified_price"] += 0 if r.get("price_verified") else 1
        R["gateway_cost"] = {"calls": n_call, "calls_matching_lane_name": n_match,
                             "est_usd_matching": round(cost["usd"], 2), "rows_price_not_verified": cost["unverified_price"]}
    except Exception as e:
        R["gateway_cost"] = f"UNAVAILABLE ({type(e).__name__})"
    # 6 verification-gap indicator
    hit = collections.Counter()
    for n, (st, mt, txt) in rep.items():
        for w in {m.group(0).lower() for m in WORDS.finditer(txt)}:
            hit[w] += 1
    R["words"] = dict(hit)
    R["words_any"] = sum(1 for _, _, t in rep.values() if WORDS.search(t))
    return R


def render(R):
    o = []
    A = o.append
    t = R["outcome_total"]
    done, n = t.get("done", 0), R["n_reports"]
    A("# harness-kpi\n")
    A("| metric | value | n | caveat |\n|---|---|---|---|")
    A(f"| runs with report | {n} | {n} | reports/*.json + *.md, one per name |")
    A(f"| success (status=done) | {done}/{n} = {100*done/max(n,1):.1f}% | {n} | partial={t.get('partial',0)} failed={t.get('failed',0)} blocked={t.get('blocked',0)} unknown={t.get('unknown',0)}; 'done' is self-reported |")
    tc = R["tier_check"]
    if isinstance(tc, dict) and tc.get("unavailable"):
        A(f"| tier requested != model ran | UNAVAILABLE | - | {tc['unavailable']} |")
    elif isinstance(tc, dict):
        A(f"| tier requested != model ran | {tc['mismatch']}/{tc['checked']} | {tc['checked']} | only runs with tier in state json AND usage rows; {tc['no_usage_rows']} had no usage rows; {R['n_state']-R['n_state_tier']} runs have no tier field (requested tier UNAVAILABLE) |")
    else:
        A(f"| tier requested != model ran | {tc} | - | |")
    A(f"| briefs reused (>1 turn file) | {R['briefs_reused']}/{R['n_briefs']} | {R['n_briefs']} | multi-turn resume, not a name collision |")
    A(f"| briefs with no report (orphans) | {len(R['briefs_no_report'])} | {R['n_briefs']} | |")
    A(f"| reports with no brief dir | {R['reports_no_brief']} | {n} | |")
    A(f"| reports without terminal status | {R['reports_no_terminal']} | {n} | status not done/blocked/failed/partial |")
    w = R["wall_all"]
    A(f"| wall time median / p90 (min) | {w[1]} / {w[2]} | {w[0]} | {R['wall_note']} |" if w else "| wall time | UNAVAILABLE | 0 | |")
    g = R["gateway_cost"]
    if isinstance(g, dict):
        A(f"| external call cost attributable to a run | est ${g['est_usd_matching']} | {g['calls_matching_lane_name']}/{g['calls']} calls | caller==run name only; non-model external calls, NOT model token cost; {g['rows_price_not_verified']} rows price_verified=false |")
    A("| Model token cost per run | UNAVAILABLE | - | no price table in data; tokens only (below) |")
    A(f"| reports mentioning correction/wrong/UNVERIFIED/BLOCKED | {R['words_any']}/{n} | {n} | word indicator, not a rate; words occur in negations too |")
    A("\n## Outcomes per week (by report mtime)\n\n| week | statuses |\n|---|---|")
    for wk, c in R["outcomes"].items():
        A(f"| {wk} | {c} |")
    A("\n## Wall time per week (n, median min, p90 min)\n\n| week | n, med, p90 |\n|---|---|")
    for wk, c in R["wall_min"].items():
        A(f"| {wk} | {c} |")
    A("\n## Tier\n")
    A(f"- requested tier distribution (state json): {R['tier_dist']}")
    if isinstance(tc, dict):
        A(f"- mismatch pairs requested->ran: {tc['mismatch_pairs']}")
        A(f"- top model of checked runs: {tc['ran_models']}")
    A(f"- tier field present per week of state-file mtime: {R['tier_field_by_week']}")
    A(f"- runs without tier field, model that ran: {R.get('notier_ran')}")
    A(f"\n## Tokens by run ({R['usage_label']}; session_count, input, output, cache_read)\n\n{R['tokens_by_lane']}")
    A(f"\n## Word indicator detail\n\n{R['words']}")
    A("\n## UNAVAILABLE\n\n- Model token cost per run (no price data)\n- requested tier for runs without `tier` in state json\n- exact run start/end (only file mtimes)\n- true correction rate (words only)")
    return "\n".join(o) + "\n"


SMOKE = re.compile(r"smoke|probe|selftest|ping|(^|[-_])test|tier-?check|healthcheck|^ab-|canary|dryrun|hello", re.I)
CRASH = re.compile(r"Connection lost|API Error|error_during|Prompt is too long|rate.?limit|ECONNRESET|overloaded|Traceback \(most recent", re.I)
SHA = re.compile(r"\b(?=[0-9a-f]*[0-9])(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}\b")
PATH = re.compile(r"(?<![\w/.:-])((?:~|/)?[\w.-]+(?:/[\w.@-]+)+\.[A-Za-z0-9]{1,5})\b")
SECRET = re.compile(r"sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|gh[pous]_[A-Za-z0-9]{30,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}|(?i:(?:api[_-]?key|token|secret|password)\s*[=:]\s*['\"]?[A-Za-z0-9_\-]{24,})")
BUCKETS = (("a", "report exists, deliverable evidenced (cited SHA or file exists)"),
           ("b", "report exists, truncated/crashed (<200 B, or crash pattern, or ran without report)"),
           ("c", "smoke/test/probe run, no DONE line expected (name rule)"),
           ("d", "brief never run (no state json / session_id)"),
           ("e", "unknown (no evidence either way)"))


def _git_has(cwd, sha):
    if not cwd or not os.path.isdir(cwd):
        return False
    r = subprocess.run(["git", "-C", cwd, "cat-file", "-e", sha + "^{commit}"], capture_output=True)
    return r.returncode == 0


def _evidence(txt, cwd):
    for sha in list(dict.fromkeys(SHA.findall(txt)))[:15]:  # trunc-ok: list length cap
        if _git_has(cwd, sha):
            return True
    for m in list(dict.fromkeys(PATH.findall(txt)))[:25]:  # trunc-ok: list length cap
        pth = os.path.expanduser(m)
        if not os.path.isabs(pth) and cwd:
            pth = os.path.join(cwd, pth)
        if os.path.isfile(pth):
            return True
    return False


def outcome(state):
    rep = load_reports(state)
    names_b = {os.path.basename(d.rstrip("/")) for d in glob.glob(f"{state}/briefs/*") if os.path.isdir(d)}
    items = []  # (kind, name)
    cnt = collections.Counter()
    ex = collections.defaultdict(list)
    secrets = 0
    done_n = sum(1 for st, _, _ in rep.values() if st == "done")

    def put(kind, bucket, name):
        cnt[(kind, bucket)] += 1
        ex[bucket].append(name)

    for n in sorted(rep):
        st, _, txt = rep[n]
        if st in ("done", "blocked", "failed", "partial"):
            continue
        if SECRET.search(txt):
            secrets += 1
        sj = load_json(f"{state}/{n}.json")
        cwd = sj.get("cwd") if isinstance(sj, dict) else None
        if SMOKE.search(n):
            b = "c"
        elif _evidence(txt, cwd):
            b = "a"
        elif len(txt.strip()) < 200 or CRASH.search(txt[-3000:]):
            b = "b"
        else:
            b = "e"
        put("report", b, n)
    for n in sorted(names_b - set(rep)):
        sj = load_json(f"{state}/{n}.json")
        ran = isinstance(sj, dict) and sj.get("session_id")
        b = "c" if SMOKE.search(n) else ("b" if ran else "d")
        put("orphan", b, n)
    return {"cnt": cnt, "ex": ex, "secrets": secrets, "done": done_n, "n_reports": len(rep),
            "n_noterm": sum(v for (k, _), v in cnt.items() if k == "report"),
            "n_orph": sum(v for (k, _), v in cnt.items() if k == "orphan")}


def render_outcome(O):
    o, A = [], None
    A = o.append
    A("# harness-kpi --outcome\n")
    A("| bucket | meaning | no-terminal reports | orphan briefs | total |\n|---|---|---|---|---|")
    for b, m in BUCKETS:
        r, q = O["cnt"][("report", b)], O["cnt"][("orphan", b)]
        A(f"| ({b}) | {m} | {r} | {q} | {r+q} |")
    A(f"| sum | | {O['n_noterm']} | {O['n_orph']} | {O['n_noterm']+O['n_orph']} |")
    n, d, a = O["n_reports"], O["done"], O["cnt"][("report", "a")]
    A(f"\nSuccess rate over {n} reports: lower bound (DONE only) {d}/{n} = {100*d/max(n,1):.1f}%; "
      f"upper bound (DONE + bucket a) {d+a}/{n} = {100*(d+a)/max(n,1):.1f}%. Range {100*d/max(n,1):.1f}%-{100*(d+a)/max(n,1):.1f}%.")
    A(f"Reports containing secret-looking strings (counted, not quoted): {O['secrets']}")
    A("\n## Samples (10 per bucket, every k-th name, names only)\n")
    for b, _ in BUCKETS:
        L = O["ex"][b]
        k = max(1, len(L) // 10)
        A(f"- ({b}) n={len(L)}: " + ", ".join(L[::k][:10]))  # trunc-ok: list length cap
    return "\n".join(o) + "\n"
