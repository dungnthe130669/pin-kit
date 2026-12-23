import json, os, subprocess, sys, tempfile, unittest
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
import providers

CAT = providers.load()
B = os.path.join(KIT, "bin", "kit-cost")
T = {"input": 1000000, "cache_creation": 1000000, "cache_read": 1000000, "output": 1000000}
Z = {"input": 0, "cache_creation": 0, "cache_read": 0, "output": 0}


def entry(m, p=None):
    return providers.find_model(CAT, m, p)[2]


class Catalog(unittest.TestCase):
    def test_every_provider_has_source_and_style(self):
        for n, p in CAT["providers"].items():
            self.assertTrue(p["source_url"].startswith("https://"), n)
            self.assertRegex(p["retrieved"], r"^\d{4}-\d\d-\d\d$")
            self.assertIn(p["api_style"], providers.API_STYLES, n)
            for s in p.get("also", []):
                self.assertIn(s, providers.API_STYLES)
        self.assertEqual({"anthropic-messages", "openai-chat", "openai-responses", "gemini"},
                         {s for p in CAT["providers"].values() for s in providers.api_styles(p)})

    def test_unverified_models_have_null_price_and_note(self):
        for m in ("gpt-6.1-terra", "gpt-6-luna"):
            e = entry(m)
            self.assertIsNone(e["input"]); self.assertFalse(e["price_verified"]); self.assertIn("UNVERIFIED", e["notes"])

    def test_matches_example_price_table_for_anthropic(self):
        pt = json.load(open(os.path.join(KIT, "deployments", "example", "price-table.json")))["families"]
        for fam, mid in (("opus", "claude-opus-5-5"), ("sonnet", "claude-sonnet-5-5"), ("haiku", "claude-haiku-5-5")):
            e = entry(mid, "anthropic")
            for k in ("input", "output", "cache_read", "cache_write_5m", "cache_write_1h"):
                self.assertEqual(e[k], pt[fam][k], (fam, k))


class Cost(unittest.TestCase):
    def test_cache_ttl_range(self):
        c = providers.cost(T, entry("claude-sonnet-5-5"))
        self.assertEqual((c["usd_low"], c["usd_high"]), (14.6, 16.1))

    def test_openai_ttl_range(self):
        c = providers.cost(T, entry("gpt-6.2-sol"))
        self.assertEqual((c["usd_low"], c["usd_high"]), (14.6, 17.1))     # 2+10+0.1 + write 2.5..5

    def test_no_write_price_bills_as_input(self):
        c = providers.cost(T, entry("gemini-4-neon"))
        self.assertEqual((c["usd_low"], c["usd_high"]), (3 + 15 + 0.15 + 3,) * 2)

    def test_null_price_gives_none(self):
        self.assertIsNone(providers.cost(T, entry("gpt-6-luna")))
        self.assertIsNone(providers.cost(dict(Z, cache_read=1), entry("qwen4-max")))   # cache_read null
        self.assertIsNotNone(providers.cost(dict(Z, input=5, output=5), entry("qwen4-max")))

    def test_off_peak_low_bound(self):
        c = providers.cost(dict(Z, input=1000000), entry("deepseek-flash"))
        self.assertEqual((c["usd_low"], c["usd_high"]), (0.15, 0.3))

    def test_schedule_step_by_date(self):
        t = dict(Z, input=1000000)
        self.assertEqual(providers.cost(t, entry("gemini-3.8-flash"), "2026-12-31")["usd_high"], 0.75)
        self.assertEqual(providers.cost(t, entry("gemini-3.8-flash"), "2027-01-01")["usd_high"], 1.5)

    def test_long_context_range_and_per_turn(self):
        e = entry("gemini-3.1-pro-preview")
        agg = providers.cost(dict(Z, input=300000), e)
        self.assertEqual((agg["usd_low"], agg["usd_high"]), (0.6, 1.2))               # unknown split -> range
        pt = providers.cost(dict(Z, input=300000), e, turns=[dict(Z, input=100000)] * 3)
        self.assertEqual((pt["usd_low"], pt["usd_high"]), (0.6, 0.6))                 # all turns below threshold
        big = providers.cost(dict(Z, input=300000), e, turns=[dict(Z, input=300000)])
        self.assertEqual(big["usd_low"], 1.2)

    def test_zero_tokens_zero_cost(self):
        self.assertEqual(providers.cost(Z, entry("gpt-6.2-sol"))["usd_high"], 0)


class Cli(unittest.TestCase):
    def run_(self, *a):
        return subprocess.run([B] + list(a), capture_output=True, text=True)

    def test_json_and_exit_codes(self):
        r = self.run_("--provider", "openai", "--model", "gpt-6.2-sol", "--tokens", json.dumps(T), "--json")
        self.assertEqual(r.returncode, 0)
        o = json.loads(r.stdout)
        self.assertTrue(o["price_verified"]); self.assertEqual(o["usd_high"], 17.1); self.assertIn("openai.com", o["source_url"])
        self.assertEqual(self.run_("--provider", "openai", "--model", "gpt-6-luna", "--tokens", json.dumps(T)).returncode, 3)
        self.assertEqual(self.run_("--provider", "openai", "--model", "nope", "--tokens", json.dumps(T)).returncode, 2)
        self.assertEqual(self.run_("--provider", "zzz", "--model", "x", "--tokens", "{}").returncode, 2)

    def test_trace_input(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "t.json")
            sys.path.insert(0, KIT)
            import adapters
            json.dump(adapters.get("codex").trace(os.path.join(KIT, "tests/fixtures/transcripts/codex-rollout.synthetic.jsonl")), open(f, "w"))
            r = self.run_("--provider", "openai", "--model", "gpt-6.2-sol", "--trace", f, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertGreater(json.loads(r.stdout)["usd_high"], 0)


class HostedProviders(unittest.TestCase):
    def test_vertex_verified_bedrock_azure_null(self):
        e = providers.find_model(CAT, "gemini-4-neon", "google-vertex")[2]
        c = providers.cost(dict(Z, input=1000000, output=1000000), e)
        self.assertEqual((c["usd_low"], c["usd_high"]), (18.0, 18.0))
        for prov, m in (("aws-bedrock", "claude-sonnet-5-5"), ("azure-openai", "gpt-6.2-sol")):
            self.assertIsNone(providers.cost(dict(Z, input=10), providers.find_model(CAT, m, prov)[2]), prov)


if __name__ == "__main__":
    unittest.main()
