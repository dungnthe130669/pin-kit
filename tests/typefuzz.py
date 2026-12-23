"""Schema-driven type-confusion fuzz harness (engineering guard (a), docs/ENGINEERING-GUARDS.md).

One reusable engine for every surface that parses untrusted structured input (config, records, traces, gate results, hook configs,
CLI args). The CONTRACT it enforces is the same everywhere: for ANY value of ANY field the code under test either succeeds or raises
one of the surface's TYPED errors - never TypeError/AttributeError/OverflowError/KeyError/ValueError-from-the-stdlib escaping.

Paths are enumerated FROM THE CODE'S OWN DECLARATIONS (key tuples / rule tables / the example document), not hand-listed per test, so a
newly added key is fuzzed by construction."""
import copy
import itertools

NAN, INF = float("nan"), float("inf")
HUGE = 10 ** 400
# every JSON type + the non-finite/huge numbers json.loads happily produces (NaN, Infinity, 1e999, big ints)
CONFUSIONS = [None, True, False, 0, 1, -1, 1.5, HUGE, -HUGE, NAN, INF, -INF, "", "x", "ghp_" + "a" * 36, [], [1], [None], ["x"], [[]], [{}],
              {}, {"a": 1}, {"": None}, {"x": {"y": [None]}}]


def paths(doc, prefix=()):
    """All dict/list paths of an example document (every key at every depth), as tuples."""
    out = []
    if isinstance(doc, dict):
        for k, v in doc.items():
            out.append(prefix + (k,))
            out += paths(v, prefix + (k,))
    elif isinstance(doc, list):
        for i, v in enumerate(doc[:3]):
            out.append(prefix + (i,))
            out += paths(v, prefix + (i,))
    return out


def set_path(doc, path, value):
    d = copy.deepcopy(doc)
    cur = d
    for k in path[:-1]:
        cur = cur[k]
    cur[path[-1]] = copy.deepcopy(value)
    return d


def drop_path(doc, path):
    d = copy.deepcopy(doc)
    cur = d
    for k in path[:-1]:
        cur = cur[k]
    if isinstance(cur, dict):
        cur.pop(path[-1], None)
    return d


def variants(doc, extra_paths=(), values=None):
    """Yield (description, mutated_doc) for every (path, confusing value) plus every path removed; also the doc replaced wholesale by each value."""
    vals = CONFUSIONS if values is None else values
    yield "whole", doc
    for v in vals:
        yield "root<-%s" % type(v).__name__, v
    for p in list(paths(doc)) + list(extra_paths):
        yield "drop %s" % (p,), drop_path(doc, p) if p[:-1] == () or _has(doc, p[:-1]) else doc
        for v in vals:
            if p[:-1] == () or _has(doc, p[:-1]):
                yield "%s<-%r" % ("/".join(map(str, p)), type(v).__name__ if not isinstance(v, (int, float, str)) or isinstance(v, bool) else v if not isinstance(v, int) or abs(v) < 1000 else "bigint"), set_path(doc, p, v)


def _has(doc, path):
    cur = doc
    for k in path:
        try:
            cur = cur[k]
        except (KeyError, IndexError, TypeError):
            return False
    return True


def _scrub(m):
    import re
    return re.sub(r"[A-Za-z0-9_]{20,}", "<long>", m)[:80]


def run_all(fn, doc, allowed, extra_paths=(), values=None, label="fn"):
    """Call fn(variant) for every variant; collect failures = exceptions NOT in `allowed`. -> (n_variants, [failure strings])."""
    n, bad = 0, []
    for desc, v in variants(doc, extra_paths, values):
        n += 1
        try:
            fn(copy.deepcopy(v))
        except allowed:
            pass
        except RecursionError:
            bad.append("%s %s: RecursionError" % (label, desc))
        except BaseException as ex:  # noqa: BLE001
            bad.append("%s %s: %s: %s" % (label, desc, type(ex).__name__, _scrub(str(ex))))
    return n, bad
