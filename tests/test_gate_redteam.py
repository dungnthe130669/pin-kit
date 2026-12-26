"""Regression tests for reproduced findings in the gate decision layer: bounded work on path and key input, bounded-shell
operands judged by the typed-read credential rules, Glob literal prefixes. Synthetic values only; gate decisions only,
nothing is executed."""
import os, random, re, sys, time, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
from test_b0b_review import ALL, REG, Box, call  # noqa: E402
from core import autonomy_policy as pol, safety, secrets  # noqa: E402

PLAIN = ALL - {c["id"] for c in REG["capabilities"] if c["deny_class"]}          # every grant that needs no approval


class Base(unittest.TestCase):
    def setUp(self):
        self.box = Box()
        self.addCleanup(self.box.cleanup)

    def decide(self, tool, args, **kw):
        return self.box.decide(call(tool, args, **kw), ALL)

    def timed(self, tool, args, limit, **kw):
        t = time.monotonic()
        d = self.decide(tool, args, **kw)
        self.assertLess(time.monotonic() - t, limit)
        return d


class LongPaths(Base):
    """RG-5."""
    def test_protected_patterns_are_linear(self):
        for e in REG["confinement"]["protected"]:
            for s in ("_acl" * 50000 + "/x", "-acls" * 40000 + "/x", ".a/settings." * 16000, "/.x" * 60000, "a.pth" * 40000 + "/"):
                t = time.monotonic()
                re.search(e["match"], s)
                self.assertLess(time.monotonic() - t, 2.0, e["id"])

    def test_acl_names_match_as_before(self):
        pat = next(e for e in REG["confinement"]["protected"] if e["id"] == "workdir_policy")["match"]
        old = re.compile(r"(?i)(^|[/_.-])acls?([_.-][^/]*)?$")
        rnd = random.Random(5)
        atoms = ["acl", "ACL", "acls", "s", "_", ".", "-", "/", "x", "\n"]
        for _ in range(20000):
            s = "".join(rnd.choice(atoms) for _ in range(rnd.randint(1, 7)))
            self.assertEqual(bool(re.search(pat, s)), bool(old.search(s)), repr(s))

    def test_oversized_path_arguments_are_refused_quickly(self):
        long = "_acl" * 20000 + "/x.py"
        for tool, args, kw in (("Write", {"file_path": long, "content": "x"}, {}), ("Read", {"file_path": long}, {}),
                               ("Grep", {"pattern": "x", "path": long}, {}), ("Glob", {"pattern": "a/" * 40000}, {}),
                               ("Glob", {"pattern": "*", "path": "a/" * 40000}, {}), ("Read", {"file_path": "a"}, {"cwd": long})):
            d = self.timed(tool, args, 2.0, **kw)
            self.assertNotEqual(d["outcome"], "allow", (tool, sorted(args), kw and "cwd"))

    def test_path_under_the_bound_is_still_decided(self):
        d = self.timed("Write", {"file_path": "_acl" * 1000 + "/x.py", "content": "x"}, 5.0)
        self.assertEqual(d["outcome"], "allow")


class TokenShapes(Base):
    """RG-5 class: the loose token rules run on file content (up to 8 MiB) and on every displayed string."""
    def test_long_token_prefix_runs_are_linear(self):
        for sh in ("eyJ", "eyJ-", "-----BEGIN PRIVATE KEY-----"):
            s = (sh * 200000)[:200000]
            t = time.monotonic()
            safety.token_shaped(s)
            safety.redact_text(s)
            self.assertLess(time.monotonic() - t, 8.0, sh)
        self.box.put("j.txt", "eyJ" * 100000)
        self.assertEqual(self.timed("Read", {"file_path": "j.txt"}, 5.0)["outcome"], "allow")

    def test_jwt_spans_match_as_before(self):
        src = dict(secrets.BUILTIN_RULES)["jwt"].replace("\\b", "")
        old, new = re.compile(src), dict(safety._loose())["jwt"]
        rnd = random.Random(7)
        atoms = ["eyJ", "ey", "J", "a", "aaaaaaaa", "-", "_", ".", " ", ".eyJ", "eyJaaaaaaaa", ".eyJbbbbbbbb.", ".cccccccc"]
        hits = 0
        for _ in range(30000):
            s = "".join(rnd.choice(atoms) for _ in range(rnd.randint(1, 14)))
            want = [m.span() for m in old.finditer(s)]
            self.assertEqual([m.span("tok") for m in new.finditer(s)], want, repr(s))
            hits += bool(want)
        self.assertGreater(hits, 100)


TERMS = REG["confinement"]["credentials"]["sensitive_keys"]


class JsonKeys(Base):
    """RG-1."""
    def test_one_huge_key_and_many_long_keys_are_bounded(self):
        for name, text in (("one", '{"' + "a1" * 2000000 + '": 1}'), ("many", "{" + ",".join('"%s": 1' % ("a1" * 500) for _ in range(4000)) + "}")):
            self.box.put(name + ".txt", text)
            d = self.timed("Read", {"file_path": name + ".txt"}, 8.0)
            self.assertEqual(d["outcome"], "allow", name)

    def test_oversized_key_naming_a_term_is_a_hit(self):
        t = time.monotonic()
        self.assertTrue(pol.structured_hit('{"' + "author_" * 600000 + '": 1}', TERMS))
        self.assertLess(time.monotonic() - t, 3.0)

    def test_the_budget_stops_the_json_walk(self):
        with self.assertRaises(pol.BudgetExceeded):
            pol.structured_hit("{" + ",".join('"author%d": 1' % i for i in range(5000)) + "}", TERMS, pol._Budget(-1))

    def test_key_verdicts_match_as_before(self):
        rnd = random.Random(11)
        atoms = ["pass", "Word", "word", "_", "-", ".", "API", "key", "Key", "auth", "or", "1", "\u0130", " ", "to", "ken", "x"]
        hits = 0
        for _ in range(20000):
            k = "".join(rnd.choice(atoms) for _ in range(rnd.randint(1, 7)))
            want = _sensitive_key_reference(k)
            self.assertEqual(pol.sensitive_key(k, TERMS), want, repr(k))
            hits += want
        self.assertGreater(hits, 1000)


def _sensitive_key_reference(key):
    """The token rule of pol.sensitive_key without any shortcut."""
    toks = pol._key_tokens(key)
    joined = {t.replace("_", "") for t in TERMS}
    if any(toks[i:i + len(t.split("_"))] == t.split("_") for t in TERMS for i in range(len(toks))):
        return True
    return any("".join(toks[i:j]) in joined for i in range(len(toks)) for j in range(i + 1, len(toks) + 1))


if __name__ == "__main__":
    unittest.main()
