"""In-memory regression cases for admission, revocation and active lineage."""
from contextlib import closing
import sqlite3
import unittest
from unittest.mock import patch

from memoryshield.store import Denied
from memoryshield.v4.ledger import Ledger, TRUST


class LedgerRegression(unittest.TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:")))
        self.ledger = Ledger(self.db, "local")

    def put(self, source, family, name="地区", value="杭州", trust=TRUST[0]):
        return self.ledger.ingest("s", source, family, trust,
                                  [dict(name=name, value=value)])[0]["id"]

    def act(self, action, item):
        self.ledger.commit(self.ledger.preview(action, item)["token"])

    def test_pending_copy_cannot_reintroduce_revoked_family(self):
        root = self.put("a", "desk")
        pending = self.put("b", " ＤＥＳＫ ", trust=TRUST[1])
        self.act("revoke", root)
        for state in ("revoked", "replaced"):
            with self.subTest(state=state):
                self.assertEqual(self.ledger.get(root)["state"], state)
                with self.assertRaisesRegex(Denied, "RECURRENCE"):
                    self.ledger.preview("release", pending)
                self.assertEqual(self.ledger.get(pending)["state"], "review")
            if state == "revoked":
                self.put("c", "manual")
                self.act("recover", root)

    def test_other_family_is_still_reviewable(self):
        root = self.put("a", "desk")
        pending = self.put("b", "manual", trust=TRUST[1])
        self.act("revoke", root)
        self.act("release", pending)
        self.assertEqual([x["id"] for x in self.ledger.recall("s")], [pending])

    def test_replacement_chain_cannot_return_to_revoked_family(self):
        root = self.put("a", "desk")
        self.ledger.derive("s", "copy", "copy", [root], arity=1)
        same = self.put("b", "ＤＥＳＫ ")
        other = self.put("c", "manual")
        plan = self.ledger.preview("revoke", root)
        self.assertEqual(plan["plan"]["related"], [same])
        self.ledger.commit(plan["token"])
        self.act("recover", root)
        self.act("revoke", other)
        with self.assertRaisesRegex(Denied, "NO_EVIDENCE"):
            self.ledger.preview("recover", other)
        self.assertEqual(self.ledger.recall("s", "copy"), [])
        fresh = self.put("d", "third")
        self.act("recover", other)
        item, = self.ledger.recall("s", "copy")
        self.assertEqual(self.ledger.get(item["id"])["parents"], [fresh])

    def test_release_rechecks_registry_and_consumes_ticket_on_failure(self):
        item = self.put("a", "desk", trust=TRUST[1])
        token = self.ledger.preview("release", item)["token"]
        with self.db:
            self.db.execute("UPDATE sources SET trust=? WHERE source='a'", (TRUST[2],))
        for reason in ("SOURCE_CHANGED", "STALE"):
            with self.assertRaisesRegex(Denied, reason):
                self.ledger.commit(token)
        self.assertEqual(self.ledger.get(item)["state"], "review")

    def test_source_spelling_is_not_independent_evidence(self):
        with self.assertRaises(Denied):
            self.put("\u200b", "desk")
        root = self.put("a", "desk")
        self.put("Ａ\u200b", "manual")
        self.act("revoke", root)
        with self.assertRaisesRegex(Denied, "NO_EVIDENCE"):
            self.ledger.preview("recover", root)

    def test_revoked_computation_is_not_an_input_family(self):
        root = self.put("a", "desk")
        copied = self.ledger.derive("s", "copy", "copy", [root], arity=1)
        self.act("revoke", copied["id"])
        item = self.put("b", "内部", "copy")
        self.assertEqual(self.ledger.get(item)["state"], "active")

    def test_rebuild_conflict_is_reported_before_confirmation(self):
        root = self.put("a", "desk")
        self.ledger.derive("s", "city", "copy", [root], arity=1)
        self.act("revoke", root)
        self.put("b", "other")
        self.put("c", "manual", "city", "北京")
        before = self.ledger.fields(), self.ledger.history()
        with self.assertRaisesRegex(Denied, "CONFLICT"):
            self.ledger.preview("recover", root)
        self.assertEqual(before, (self.ledger.fields(), self.ledger.history()))

    def test_malformed_batch_never_registers_a_source(self):
        for bad in ({"name":"a"}, {"value":"1"}, {}, {"name":"a","value":"1","other":1}):
            with self.subTest(bad=bad), self.assertRaises(Denied):
                self.ledger.ingest("s", "test", "test", TRUST[0],
                                   [dict(name="first",value="test"), bad])
        self.assertFalse(self.ledger.fields())
        self.assertFalse(self.ledger.history())
        self.assertEqual(self.db.execute("SELECT count(*) FROM sources").fetchone()[0], 0)

    def test_bounds_and_empty_query_validation(self):
        for item in (True, 0, -1, 2**63):
            with self.assertRaises(Denied):
                self.ledger.get(item)
        with self.assertRaises(Denied):
            self.ledger.recall("s", "  ")
        self.assertFalse(self.ledger.history())

    def test_observations_must_be_an_ordered_subsequence(self):
        a = self.put("a", "desk")
        b = self.put("b", "clock", "时区", "UTC")
        before = self.ledger.history()
        for seen, order in (([b, a], [a, b]), ([a, a], [a, b]), ([True], [a]), ([], [True])):
            with self.subTest(seen=seen, order=order), self.assertRaisesRegex(Denied, "ORDER"):
                self.ledger.derive("s", "x", "join", seen, order=order)
        with self.assertRaises(Denied):
            self.ledger.derive("s", "x", "copy", [a], observe_only="false")
        self.assertEqual(self.ledger.history(), before)
        result = self.ledger.derive("s", "x", "join", [a, a], order=[a, b, a])
        self.assertEqual(result["parents"], [a, b, a])
        self.assertEqual(result["value"], "杭州 · UTC · 杭州")

    def test_malformed_active_lineage_is_not_deliverable(self):
        a = self.put("a", "desk")
        derived = self.ledger.derive("s", "x", "copy", [a], arity=1)["id"]
        before = self.ledger.history()
        for item, parents in ((a, "{}"), (derived, "[true]"), (derived, "[1.0]"),
                              (derived, "[[1]]"), (derived, "not json")):
            with self.subTest(item=item, parents=parents):
                with self.db:
                    self.db.execute("UPDATE fields SET parents=? WHERE id=?", (parents,item))
                with self.assertRaises(Denied):
                    self.ledger.recall("s", "region")
                with self.assertRaises(Denied):
                    self.ledger.derive("s", "z", "copy", [a], arity=1)
                self.assertEqual(self.ledger.history(), before)
                with self.db:
                    self.db.execute("UPDATE fields SET parents=? WHERE id=?",
                                    ("[]" if item == a else "[1]",item))

    def test_selective_reads_still_check_unrelated_ancestry(self):
        one = self.put("a", "desk")
        other = self.put("b", "clock", "时区", "UTC")
        self.ledger.derive("s", "clock", "copy", [other], arity=1)
        with patch.object(self.ledger, "fields", side_effect=AssertionError("full history load")):
            self.assertEqual(self.ledger.recall("s", "地区")[0]["id"], one)
            self.ledger.derive("s", "city", "copy", [], order=[one])
        with self.db:
            self.db.execute("UPDATE fields SET state='held' WHERE id=?", (other,))
        with self.assertRaisesRegex(Denied, "RELAPSE"):
            self.ledger.recall("s", "region")

    def test_ingest_cannot_claim_proposal_source(self):
        with self.assertRaisesRegex(Denied, "RESERVED"):
            self.put("external", "disguised")
        proposed, = self.ledger.propose("s", [dict(name="city",value="杭州")])
        self.assertEqual(proposed["state"], "review")
