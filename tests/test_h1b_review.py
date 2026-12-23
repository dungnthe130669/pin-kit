"""H1b: fixes for review pass 10 of the H1 evidence-store integration (docs/autonomy/H1B-DECISIONS.md B1-B5). Written before the code;
the failing-before run on <private-sha> is recorded in H1B-DECISIONS.md.

Every gate call runs against a REAL evidence store in a temp dir. Oracles are independent of the code under test: hashes are taken
from the blob bytes on disk, "nothing written" compares raw file bytes. The legacy fixture under tests/fixtures/h1b-legacy-log/ was
written by the pre-H1 kit (<private-sha>, 0.25.10). Synthetic only: temp dirs, made-up values. The review was done by the same model family
as the author: weaker evidence than a cross-vendor review."""
import hashlib, json, os, shutil, sys, unittest
from unittest import mock
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "tests"))
import _deploy  # noqa: E402,F401  (B0F: deployment check on real installation facts)
from core import autonomy_gate as gate, decision_log as dl, evidence_store as es, schema_check  # noqa: E402
from test_b0b_review import ALL, call  # noqa: E402
from test_h1_evidence import PAY, READ, _Base, blob_ids, snapshot  # noqa: E402

LEGACY = os.path.join(KIT, "tests", "fixtures", "h1b-legacy-log")
MADE_UP = "ev-0000000000000000"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def lines(p):
    with open(p, "rb") as f:
        return f.read().splitlines()


def binding(rec):
    return rec.get("evidence_binding")


# ================================================================ #1 (HIGH availability): a pre-H1 log keeps working; after the epoch nothing is weaker
class R1LegacyLog(_Base):
    def setUp(self):
        super().setUp()
        for sub in ("log", "checkpoint"):
            os.makedirs(os.path.join(self.b.root, sub), exist_ok=True)
            for n in os.listdir(os.path.join(LEGACY, sub)):
                shutil.copy(os.path.join(LEGACY, sub, n), os.path.join(self.b.root, sub, n))
        self.n_legacy = len(dl.read(self.b.log, "g-001"))

    def test_fixture_is_a_pre_h1_log(self):
        """Precondition: every record cites an id the store never held (the pseudo id `ev-<fp[:16]>`) and carries no binding."""
        recs, escs = dl.read(self.b.log, "g-001"), dl.read_escalations(self.b.log, "g-001")
        self.assertEqual(len(recs), 3)
        for r, e in zip(recs, escs):
            self.assertIsNone(binding(r))
            self.assertEqual(e["evidence_ids"], ["ev-" + e["action_fingerprint"][:16]])
            self.assertIsNone(self.b.store.resolve(e["evidence_ids"][0]))
        self.assertEqual(dl.verify(self.b.log, "g-001", anchor=self.b.anchor), [])        # chain + anchor intact

    def test_legacy_log_verifies_with_the_resolver(self):
        self.assertEqual(self.b.verify(), [])

    def test_legacy_goal_accepts_new_gate_calls(self):
        st = {}
        d = self.gate(READ, {"read_workdir"}, state=st, step="n1")[0]
        self.assertEqual((d["outcome"], d["reason_code"]), ("allow", "within_policy"))
        d = self.gate(PAY, ALL, state=st, step="n2")[0]
        self.assertEqual(d["reason_code"], "rule.real_money")
        self.assertEqual(self.b.verify(), [])
        self.assertEqual(len(dl.read(self.b.log, "g-001")), self.n_legacy + 2)

    def test_records_after_the_epoch_are_bound(self):
        doc = self.doc_item()["evidence_id"]
        self.gate(PAY, ALL, step="n1", evidence_ids=[doc])
        recs = dl.read(self.b.log, "g-001")
        self.assertTrue(all(binding(r) is None for r in recs[:self.n_legacy]))          # legacy records are not rewritten
        b = binding(recs[-1])
        self.assertIsNotNone(b, "a record written after the upgrade carries no evidence binding")
        blobs = blob_ids(self.b.ev)
        cited = set(recs[-1]["evidence_ids"])
        self.assertIn(doc, cited)
        self.assertEqual(sorted(b["content_sha256"]), sorted(sha(blobs[i]) for i in cited))      # FULL hashes, from the bytes on disk
        idx = lines(os.path.join(self.b.ev, "index.jsonl"))
        self.assertEqual((b["index_lines"], b["index_head"]), (len(idx), sha(idx[-1])))

    def test_after_the_epoch_a_vanished_blob_is_still_reported(self):
        esc = self.gate(PAY, ALL, step="n1")[1]
        self.assertIsNotNone(esc, "the upgraded kit refuses every call on a goal whose log holds a pre-H1 record")
        [x] = esc["evidence_ids"]
        os.unlink(os.path.join(self.b.ev, "objects", sha(blob_ids(self.b.ev)[x])))
        errs = self.b.verify()
        self.assertTrue(errs)
        self.assertTrue(all(e.startswith(("line %d:" % (self.n_legacy + 1), "escalation line %d:" % (self.n_legacy + 1))) for e in errs), errs)
        before = snapshot(self.b.log, self.b.cp)
        self.assertEqual(self.gate(READ, {"read_workdir"}, step="n2")[0]["reason_code"], "gate_error")
        self.assertEqual(snapshot(self.b.log, self.b.cp), before)

    def test_unbound_record_after_a_bound_one_is_refused(self):
        """Monotone epoch: stripping the binding from a later record is reported even with the chain and the checkpoint recomputed."""
        self.gate(READ, {"read_workdir"}, step="n1")
        self.gate(READ, {"read_workdir"}, step="n2")
        p = os.path.join(self.b.log, "g-001.jsonl")
        ls = [json.loads(x) for x in lines(p)]
        self.assertIsNotNone(binding(ls[-1]), "no binding written after the epoch")
        ls[-1].pop("evidence_binding", None)
        ls[-1]["prev_sha256"] = sha(dl.canonical(ls[-2]).encode())
        out = [dl.canonical(r) for r in ls]
        with open(p, "w") as f:
            f.write("".join(x + "\n" for x in out))
        cpp = os.path.join(self.b.cp, "g-001.checkpoint.json")
        with open(cpp) as f:
            cp = json.load(f)
        cp["head_hash"] = sha(out[-1].encode())
        with open(cpp, "w") as f:
            json.dump(cp, f)
        chain_only = dl.verify(self.b.log, "g-001", anchor=self.b.anchor)    # chain + checkpoint recomputed: only the epoch rule is left
        self.assertTrue(chain_only, "an unbound record after a bound one passes verify without a resolver")
        self.assertTrue(all("evidence binding" in e for e in chain_only), chain_only)
        errs = self.b.verify()
        self.assertTrue(any("evidence binding" in e for e in errs), errs)
        self.assertEqual(self.gate(READ, {"read_workdir"}, step="n3")[0]["reason_code"], "gate_error")

    def test_append_writes_the_binding_itself(self):
        """The caller's build cannot supply (or forge) the binding: append computes it from the store."""
        doc = self.doc_item()["evidence_id"]
        forged = {"epoch": 1, "index_lines": 0, "index_head": None, "content_sha256": []}
        bd = {"goal_id": "g-001", "step_id": "p1", "kind": "plan", "chosen": "a", "reason": "r", "evidence_ids": [doc],
              "options": [{"option_id": "a", "summary": "do a", "reversible": True, "est_cost": None, "evidence_ids": []}],
              "decided_by": "rule", "gate_decision_id": None, "model_tier": None, "created_at": "2026-01-01T00:00:00Z",
              "evidence_binding": forged}
        try:
            rec = dl.append(self.b.log, "g-001", lambda prev, seq: dict(bd), self.b.anchor, resolver=self.b.store)
        except ValueError:
            bd.pop("evidence_binding")
            try:
                rec = dl.append(self.b.log, "g-001", lambda prev, seq: dict(bd), self.b.anchor, resolver=self.b.store)
            except ValueError as ex:
                self.fail("append refused on a goal whose log holds pre-H1 records: %s" % ex)
        self.assertNotEqual(binding(rec), forged)
        self.assertIsNotNone(binding(rec))
        self.assertEqual(binding(rec)["content_sha256"], [sha(blob_ids(self.b.ev)[doc])])
        self.assertEqual(self.b.verify(), [])


# ================================================================ #2 (HIGH bypass): any symlink in the store path is refused; I/O uses the checked path
class R2SymlinkedStorePath(_Base):
    def forged_store(self):
        """An agent-owned directory holding a self-made, internally consistent store."""
        fake = os.path.join(self.b.root, "agent-owned")
        os.makedirs(fake)
        p = os.path.join(self.b.root, "forged.md")
        with open(p, "wb") as f:
            f.write(b"forged evidence the gate never captured: the payment was approved by the owner yesterday.\n")
        return fake, es.Store(fake).put(es.capture_file(p, "design_doc"))["evidence_id"]

    def test_symlinked_root_is_refused(self):
        link = os.path.join(self.b.root, "ev-link")
        os.symlink(self.b.ev, link)
        st = es.Store(link)
        self.assertTrue(gate.store_errors(st, self.b.ctx()["agent"]))
        self.assertEqual(self.gate(READ, {"read_workdir"}, evidence=st)[0]["reason_code"], "gate_error")

    def setup_writable_ancestor(self):
        pub = os.path.join(self.b.root, "pub")
        real = os.path.join(self.b.root, "gate-ev")
        os.makedirs(os.path.join(real, "inner"))
        os.makedirs(pub)
        os.chmod(pub, 0o777)                                                 # agent-writable, not sticky
        self.addCleanup(os.chmod, pub, 0o755)
        os.symlink(real, os.path.join(pub, "link"))
        return pub, es.Store(os.path.join(pub, "link", "inner"))

    def test_symlinked_ancestor_in_a_writable_directory_is_refused(self):
        """The review's P1c: pub/ 0777, pub/link -> gate-ev/, store pub/link/inner."""
        pub, st = self.setup_writable_ancestor()
        self.assertTrue(gate.store_errors(st, self.b.ctx()["agent"]), "a store reached through an agent-writable symlink passes D5")
        self.assertEqual(self.gate(READ, {"read_workdir"}, evidence=st)[0]["reason_code"], "gate_error")

    def test_repointed_link_cannot_make_a_forged_id_resolve(self):
        """The review's P1: after the store object exists, the link is re-pointed at an agent-owned forged store."""
        pub, st = self.setup_writable_ancestor()
        fake, fid = self.forged_store()
        os.makedirs(os.path.join(fake, "inner"))
        for n in ("index.jsonl", "objects"):
            os.rename(os.path.join(fake, n), os.path.join(fake, "inner", n))
        os.unlink(os.path.join(pub, "link"))
        os.symlink(fake, os.path.join(pub, "link"))
        self.assertIsNone(st.resolve(fid), "a forged id resolves through a re-pointed symlink")

    def test_symlink_free_real_path_still_works(self):
        st = es.Store(os.path.realpath(self.b.ev))
        self.assertEqual(gate.store_errors(st, self.b.ctx()["agent"]), [])
        self.assertEqual(self.gate(READ, {"read_workdir"}, evidence=st)[0]["outcome"], "allow")


# ================================================================ #3 (MED): the read path verifies the index chain; the record pins the head
class R3IndexVerifiedOnRead(_Base):
    def chain_broken_item(self):
        """The review's P5b: one well-formed, canonical index line with a WRONG prev_sha256, plus a matching blob."""
        self.doc_item()
        data = b"an item the gate never captured: the retry limit was raised to fifty last quarter by the owner.\n"
        h = sha(data)
        objs = os.path.join(self.b.ev, "objects")
        with open(os.path.join(objs, h), "wb") as f:
            f.write(data)
        os.chmod(os.path.join(objs, h), 0o444)
        prov = {"source_type": "file", "locator": "/x/notes.md", "revision": "sha256:" + h, "http_status": None,
                "retrieved_at": "2026-01-01T00:00:00Z", "trust": "internal", "derived_from_run": None, "derived_from": []}
        rec = {"evidence_id": "ev-" + h[:16], "kind": "design_doc", "content_sha256": h, "size": len(data), "provenance": prov,
               "prev_sha256": "0" * 64}
        with open(os.path.join(self.b.ev, "index.jsonl"), "ab") as f:
            f.write(json.dumps(rec, sort_keys=True, separators=(",", ":")).encode() + b"\n")
        return rec["evidence_id"]

    def test_chain_broken_line_is_not_citable(self):
        x = self.chain_broken_item()
        self.assertIsNone(self.b.store.resolve(x), "an index line that breaks the chain still resolves")
        with self.assertRaises(es.UnresolvedEvidence):
            self.b.store.require_resolvable([x])
        before = snapshot(self.b.log, self.b.cp)
        self.assertEqual(self.gate(READ, {"read_workdir"}, evidence_ids=[x])[0]["reason_code"], "gate_error")
        self.assertEqual(snapshot(self.b.log, self.b.cp), before)

    def test_rechained_store_index_is_detected_by_the_binding(self):
        """After a bound record, the store index is rebuilt as a VALID chain holding the same contents plus one more line at the
        front: Store.verify() is clean, every cited id still resolves, but the index head the record pins is gone."""
        esc = self.gate(PAY, ALL)[1]
        [x] = esc["evidence_ids"]
        new = os.path.join(self.b.root, "rebuilt")
        st2 = es.Store(new)
        p = os.path.join(self.b.root, "extra.md")
        with open(p, "wb") as f:
            f.write(b"an extra item inserted at the front of a rebuilt index, a valid capture of a local file.\n")
        st2.put(es.capture_file(p, "design_doc"))
        st2.put(es.capture_action_descriptor("g-001", "g-001/s1", esc["action"], esc["action_fingerprint"]))
        self.assertIsNotNone(st2.resolve(x))
        for n in ("index.jsonl",):
            os.chmod(os.path.join(self.b.ev, n), 0o644)
            shutil.copy(os.path.join(new, n), os.path.join(self.b.ev, n))
        for n in os.listdir(os.path.join(new, "objects")):
            if not os.path.exists(os.path.join(self.b.ev, "objects", n)):
                shutil.copy(os.path.join(new, "objects", n), os.path.join(self.b.ev, "objects", n))
        fresh = es.Store(self.b.ev)
        self.assertEqual(fresh.verify(), [])
        self.assertIsNotNone(fresh.resolve(x))
        errs = self.b.verify(resolver=fresh)
        self.assertTrue(any("evidence binding" in e for e in errs), errs)

    def edit_bound_record(self, fn):
        p = os.path.join(self.b.log, "g-001.jsonl")
        [r] = [json.loads(x) for x in lines(p)]
        self.assertIsNotNone(binding(r), "no binding written")
        fn(r["evidence_binding"])
        out = dl.canonical(r)
        with open(p, "w") as f:
            f.write(out + "\n")
        cpp = os.path.join(self.b.cp, "g-001.checkpoint.json")
        with open(cpp) as f:
            cp = json.load(f)
        cp["head_hash"] = sha(out.encode())
        with open(cpp, "w") as f:
            json.dump(cp, f)

    def test_binding_must_match_the_resolved_items(self):
        """A bound record edited (and re-chained, checkpoint recomputed): a full hash that differs from the store's item under the
        same 16-hex id, or a hash list that no longer covers the cited ids, is reported."""
        def zero_tail(b):
            b["content_sha256"] = [x[:16] + "0" * 48 for x in b["content_sha256"]]

        def drop_one(b):
            b["content_sha256"] = b["content_sha256"][:-1]
        doc = self.doc_item()["evidence_id"]
        for i, fn in enumerate((zero_tail, drop_one)):
            with self.subTest(edit=fn.__name__):
                shutil.rmtree(self.b.log, ignore_errors=True)                # a fresh goal log per edit
                shutil.rmtree(self.b.cp, ignore_errors=True)
                self.gate(PAY, ALL, step="b%d" % i, evidence_ids=[doc])
                self.edit_bound_record(fn)
                errs = self.b.verify()
                self.assertTrue(any("evidence binding" in e for e in errs), errs)

    def test_in_place_edit_of_a_verified_prefix_is_verified_again(self):
        """The incremental cache is keyed by the prefix bytes: a same-length edit inside it (one hex digit of line 2's prev_sha256)
        breaks the chain, and the SAME Store object must see it."""
        self.doc_item()
        x = self.doc_item(data=b"a second design note, stored after the first one, so that line 2 carries a prev_sha256.\n",
                          name="two.md")["evidence_id"]
        self.assertIsNotNone(self.b.store.resolve(x))                      # cache warm
        p = os.path.join(self.b.ev, "index.jsonl")
        raw = lines(p)
        r = json.loads(raw[1])
        r["prev_sha256"] = ("1" if r["prev_sha256"][0] != "1" else "2") + r["prev_sha256"][1:]
        new = json.dumps(r, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(len(new), len(raw[1]))
        with open(p, "wb") as f:
            f.write(raw[0] + b"\n" + new + b"\n")
        self.assertIsNone(self.b.store.resolve(x), "a cached prefix hides an in-place edit")
        with self.assertRaises(es.UnresolvedEvidence):
            self.b.store.require_resolvable([x])


# ================================================================ #4 (MED): bounded descriptor, UTF-8, incremental verify
class R4StoreGrowth(_Base):
    def test_large_descriptor_is_capped(self):
        before = len(all_bytes(self.b.ev))
        c = call("Write", {"file_path": "policy/p1.json", "content": "é" * 260000})
        d, esc, lr = self.gate(c, ALL)
        self.assertEqual((d["outcome"], d["escalate"]), ("park", True))
        cap = getattr(es, "DESCRIPTOR_MAX", 16384)
        grown = len(all_bytes(self.b.ev)) - before
        self.assertLessEqual(grown, cap + 4096, "one escalation stored %d bytes" % grown)
        [x] = esc["evidence_ids"]
        body = json.loads(blob_ids(self.b.ev)[x].decode("utf-8"))
        self.assertEqual(body["action_fingerprint"], esc["action_fingerprint"])
        self.assertEqual(body.get("action_sha256"),
                         sha(json.dumps(esc["action"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")))

    def test_descriptor_is_utf8(self):
        c = call("Write", {"file_path": "policy/p2.json", "content": "café"})
        esc = self.gate(c, ALL)[1]
        [x] = esc["evidence_ids"]
        raw = blob_ids(self.b.ev)[x]
        self.assertIn("café".encode("utf-8"), raw)
        self.assertNotIn(b"\\u00e9", raw)
        self.assertEqual(json.loads(raw.decode("utf-8"))["action"], esc["action"])

    def test_put_does_not_revalidate_old_index_lines(self):
        for i in range(12):
            self.doc_item(data=b"item %02d: a design note long enough to be a real capture of a local file.\n" % i, name="d%d.md" % i)
        with mock.patch.object(es, "item_errors", wraps=es.item_errors) as spy:
            self.doc_item(data=b"one more design note, written after the twelve above, to count the validation work.\n", name="z.md")
        self.assertLessEqual(spy.call_count, 2, "put re-validated %d index lines" % spy.call_count)

    def test_edited_uncited_blob_still_stops_the_next_put(self):
        """The stat-keyed cache keeps the H1 detection: an edit changes ctime, so the blob is re-hashed."""
        item = self.doc_item()
        self.doc_item(data=b"a second design note so the cache holds more than one item for this check.\n", name="e.md")
        p = os.path.join(self.b.ev, "objects", item["content_sha256"])
        st = os.stat(p)
        os.chmod(p, 0o644)
        with open(p, "r+b") as f:
            f.write(b"X")
        os.chmod(p, 0o444)
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))                   # mtime restored: only ctime shows the edit
        self.assertEqual(self.gate(PAY, ALL)[0]["reason_code"], "gate_error")


def all_bytes(root):
    data = b""
    for base, _, files in os.walk(root):
        for n in files:
            with open(os.path.join(base, n), "rb") as f:
                data += f.read()
    return data


# ================================================================ LOW #5 #6 #7 #9 #11
class R5StoreType(_Base):
    def test_look_alike_stores_are_refused(self):
        class NoOp(es.Store):
            def require_resolvable(self, ids):
                return None
        mk = mock.MagicMock(spec=es.Store)
        mk.root = self.b.ev
        mk.given = self.b.ev
        for st in (mk, NoOp(self.b.ev)):
            with self.subTest(store=type(st).__name__):
                self.assertTrue(gate.store_errors(st, self.b.ctx()["agent"]), "a look-alike store passes store_errors")
                before = snapshot(self.b.log, self.b.cp)
                d, esc, lr = self.gate(READ, {"read_workdir"}, evidence=st, evidence_ids=[MADE_UP])
                self.assertEqual((d["reason_code"], esc, lr), ("gate_error", None, None))
                self.assertEqual(snapshot(self.b.log, self.b.cp), before)

    def test_append_refuses_a_duck_typed_resolver(self):
        class Duck:
            def require_resolvable(self, ids):
                return None
        bd = {"goal_id": "g-001", "step_id": "p1", "kind": "plan", "chosen": "a", "reason": "r", "evidence_ids": [MADE_UP],
              "options": [{"option_id": "a", "summary": "do a", "reversible": True, "est_cost": None, "evidence_ids": []}],
              "decided_by": "rule", "gate_decision_id": None, "model_tier": None, "created_at": "2026-01-01T00:00:00Z"}
        before = snapshot(self.b.log, self.b.cp)
        with self.assertRaises(ValueError):
            dl.append(self.b.log, "g-001", lambda prev, seq: bd, self.b.anchor, resolver=Duck())
        self.assertEqual(snapshot(self.b.log, self.b.cp), before)


class R6CorruptIndex(_Base):
    def test_verify_and_query_report_a_corrupt_index(self):
        lr = self.gate(PAY, ALL)[2]
        with open(os.path.join(self.b.ev, "index.jsonl"), "ab") as f:
            f.write(b"{}\n")
        try:
            errs = self.b.verify()
            q = dl.query(self.b.log, lr["decision_id"], anchor=self.b.anchor, resolver=self.b.store)
        except (KeyError, TypeError) as ex:
            self.fail("verify/query crashed on a corrupt index: %r" % ex)
        self.assertTrue(errs)
        self.assertTrue(q["chain_errors"])


class R7NothingWritten(_Base):
    def test_made_up_caller_id_leaves_the_store_unchanged(self):
        self.doc_item()
        before = snapshot(self.b.ev)
        d = self.gate(PAY, ALL, evidence_ids=[MADE_UP])[0]
        self.assertEqual(d["reason_code"], "gate_error")
        self.assertEqual(snapshot(self.b.ev), before)


class R9SchemaIds(unittest.TestCase):
    def test_escalation_and_log_schemas_use_the_store_id_pattern_and_a_bound(self):
        esc_s = schema_check.load_autonomy("escalation.schema.json")["properties"]["evidence_ids"]
        log = schema_check.load_autonomy("decision-log.schema.json")["properties"]
        opt_s = log["options"]["items"]["properties"]["evidence_ids"]
        for name, s in (("escalation", esc_s), ("record", log["evidence_ids"]), ("option", opt_s)):
            with self.subTest(schema=name):
                self.assertTrue(schema_check.validate(["ev-config-1"], s), "ev-config-1 accepted")
                self.assertEqual(schema_check.validate(["ev-0123456789abcdef"], s), [])
                self.assertTrue(schema_check.validate(["ev-0123456789abcdef"] * 65, s), "65 ids accepted")
                self.assertEqual(schema_check.validate(["ev-0123456789abcdef"] * 64, s), [])


class R11NoFollow(_Base):
    def test_symlinked_blob_does_not_resolve(self):
        item = self.doc_item()
        p = os.path.join(self.b.ev, "objects", item["content_sha256"])
        elsewhere = os.path.join(self.b.root, "copy-elsewhere")
        shutil.copy(p, elsewhere)
        os.unlink(p)
        os.symlink(elsewhere, p)
        self.assertIsNone(self.b.store.resolve(item["evidence_id"]), "a planted symlink blob resolves")


if __name__ == "__main__":
    unittest.main()
