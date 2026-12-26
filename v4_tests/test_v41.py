"""Regression cases for the six V4.0 review findings. Synthetic records only."""
from contextlib import closing
from itertools import permutations
from pathlib import Path
import sqlite3
import tempfile
import unittest

from memoryshield.store import Denied
from memoryshield.v4.ledger import Ledger
from memoryshield.v4.__main__ import archive_at, demo_files, Console, Observer


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.open()

    def open(self, blob=None):
        db = self.enterContext(closing(sqlite3.connect(":memory:")))
        if blob:
            db.deserialize(blob)
        self.s = Ledger(db, "a")

    def put(self, source, group, name="颜色", value="蓝色"):
        return self.s.ingest("one",source,group,"已核实",[dict(name=name,value=value)])[0]["id"]

    def act(self, action, item):
        ticket = self.s.preview(action,item)
        self.s.commit(ticket["token"])
        return ticket["plan"]

    def test_missing_order_is_not_cleared_by_recovery(self):
        a = self.put("a","desk")
        pending = self.s.derive("two","摘要","copy",[a])
        self.assertEqual(pending["state"],"review")
        self.act("revoke",a)
        b = self.put("b","manual")
        self.open(self.s.db.serialize())
        plan = self.act("recover",a)
        self.assertFalse(self.s.recall("three","摘要"))
        self.assertEqual(plan["skipped"][0]["old"],pending["id"])
        self.assertIn("独立核对",plan["skipped"][0]["reason"])
        self.open(self.s.db.serialize())
        self.assertFalse(self.s.recall("four","摘要"))
        with self.assertRaises(Denied):
            self.act("release",pending["id"])
        fresh = self.s.derive("five","摘要","copy",[],order=[b])
        self.assertEqual(fresh["state"],"active")

    def test_legacy_held_without_proof(self):
        a = self.put("a","desk")
        c = self.s.derive("two","摘要","copy",[a])
        self.act("revoke",a)
        with self.s.db:
            self.s.db.execute("UPDATE fields SET state='held' WHERE id=?",(c["id"],))
        self.put("b","independent")
        self.act("recover",a)
        self.assertFalse(self.s.recall("three","摘要"))

    def test_group_variants_do_not_prove_independence(self):
        a = self.put("a","desk")
        for i,group in enumerate(["desk ","ＤＥＳＫ","Desk","de\u200bsk"," desk\u3000"]):
            self.put("copy"+str(i),group)
        self.act("revoke",a)
        with self.assertRaisesRegex(Denied,"NO_EVIDENCE"):
            self.s.preview("recover",a)
        self.assertEqual(self.s.get(self.put("other"," DESK "))["state"],"blocked")
        with self.assertRaises(Denied):
            self.put("blank","\u200b")
        self.put("manual","independent")
        self.act("recover",a)

    def test_legacy_alias_and_unregistered_support(self):
        a = self.put("a","desk")
        b = self.put("b","other")
        with self.s.db:
            self.s.db.execute("UPDATE fields SET family='DESK ' WHERE id=?",(b,))
            self.s.db.execute("UPDATE sources SET family='DESK ' WHERE source='b'")
        self.act("revoke",a)
        with self.assertRaisesRegex(Denied,"NO_EVIDENCE"):
            self.s.preview("recover",a)
        with self.s.db:
            self.s.db.execute("DELETE FROM sources WHERE source='b'")
            self.s.db.execute("UPDATE fields SET family='other' WHERE id=?",(b,))
        with self.assertRaisesRegex(Denied,"NO_EVIDENCE"):
            self.s.preview("recover",a)

    def pair(self):
        a = self.put("a","desk")
        b = self.put("b","calendar","日期","周日")
        c = self.s.derive("two","摘要","join",[a,b,a],arity=3)["id"]
        self.s.derive("three","末项","copy",[c],arity=1)
        self.put("x","other")
        self.put("y","other2","日期","周日")
        self.act("revoke",a)
        self.act("revoke",b)
        return a,b

    def recover_pair(self, reverse):
        a,b = self.pair()
        first,last = (b,a) if reverse else (a,b)
        p = self.act("recover",first)
        self.assertFalse(self.s.recall("early","摘要"))
        self.open(self.s.db.serialize())
        self.act("recover",last)
        self.open(self.s.db.serialize())
        self.assertEqual(self.s.recall("late","末项")[0]["value"],"蓝色 · 周日 · 蓝色")
        self.assertEqual(self.s.get(7)["parents"],[5,6,5])
        self.assertEqual(self.s.get(8)["parents"],[7])
        self.assertEqual(len(p["skipped"]),2)
        self.act("revoke",5)
        self.assertFalse(self.s.recall("again","末项"))

    def test_multiroot_after_restart(self):
        self.recover_pair(False)

    def test_multiroot_reverse_order(self):
        self.recover_pair(True)

    def test_three_roots_all_orders_with_intermediate_restarts(self):
        for order in permutations(range(3)):
            with self.subTest(order=order):
                self.open()
                roots = [self.put(k,k,k,k) for k in "abc"]
                a,b,c = roots
                x = self.s.derive("one","左","join",[a,b],arity=2)["id"]
                y = self.s.derive("two","右","join",[b,c],arity=2)["id"]
                self.s.derive("three","末项","join",[y,x,y],arity=3)
                expected = self.s.recall("before","末项")[0]["value"]
                for i in roots:
                    self.act("revoke",i)
                for k in "abc":
                    self.put(k+"2",k+"2",k,k)
                for n,index in enumerate(order):
                    self.act("recover",roots[index])
                    self.open(self.s.db.serialize())
                    visible = [r["value"] for r in self.s.recall("after","末项")]
                    self.assertEqual(visible,[expected] if n==2 else [])
                self.act("revoke",8)
                self.assertFalse(self.s.recall("again","末项"))

    def test_previously_rebuilt_branch_supplies_later_join(self):
        a = self.put("a","desk")
        b = self.put("b","calendar","日期","周日")
        c = self.s.derive("two","中间项","copy",[a],arity=1)["id"]
        self.s.derive("three","末项","join",[c,b],arity=2)
        self.put("x","other")
        self.put("y","other2","日期","周日")
        for i in (a,b):
            self.act("revoke",i)
        self.act("recover",a)
        self.assertEqual(self.s.get(7)["parents"],[5])
        self.open(self.s.db.serialize())
        self.act("recover",b)
        self.assertEqual(self.s.get(8)["parents"],[7,6])
        self.assertEqual(self.s.recall("late","末项")[0]["value"],"蓝色 · 周日")

    def test_recovery_preview_is_single_use_and_rechecks_registration(self):
        a,b = self.pair()
        self.act("recover",a)
        approval = self.s.preview("recover",b)
        with self.s.db:
            self.s.db.execute("UPDATE sources SET trust='待核实' WHERE source='y'")
        with self.assertRaisesRegex(Denied,"NO_EVIDENCE"):
            self.s.commit(approval["token"])
        with self.assertRaisesRegex(Denied,"STALE"):
            self.s.commit(approval["token"])
        self.assertFalse(self.s.recall("late","末项"))
        self.assertEqual(len(self.s.recovery_history()),3)

    def test_upgrade_without_prior_mappings_does_not_guess(self):
        a,b = self.pair()
        self.act("recover",a)
        # A V4.0 copy has the same fields and events but no replacement table.
        with self.s.db:
            self.s.db.execute("DROP TABLE recovery_steps")
        before = self.s.fields()
        self.open(self.s.db.serialize())
        self.assertEqual(self.s.fields(),before)
        self.assertFalse(self.s.recovery_history())
        self.act("recover",b)
        self.assertFalse(self.s.recall("late","末项"))

    def test_revoke_support_between_approvals(self):
        a,b = self.pair()
        self.act("recover",a)
        self.act("revoke",5)
        self.act("recover",b)
        self.assertFalse(self.s.recall("late","摘要"))
        self.put("z","third")
        self.act("recover",5)
        self.assertEqual(self.s.recall("final","末项")[0]["value"],"蓝色 · 周日 · 蓝色")

    def test_derive_rolls_back_on_ancestry_fault(self):
        self.pair()
        with self.s.db:
            self.s.db.execute("UPDATE fields SET state='active' WHERE id=3")
        before = self.s.fields(),self.s.history()
        with self.assertRaisesRegex(Denied,"RELAPSE"):
            self.s.recall("bad")
        with self.assertRaisesRegex(Denied,"RELAPSE"):
            self.s.derive("bad","新摘要","copy",[3],arity=1)
        self.assertEqual(before,(self.s.fields(),self.s.history()))

    def test_recovery_trace_is_agent_scoped_and_durable(self):
        a,b = self.pair()
        self.act("recover",a)
        self.act("recover",b)
        self.open(self.s.db.serialize())
        steps = self.s.recovery_history()
        self.assertEqual(len(steps),6)
        self.assertEqual(len({r["plan_id"] for r in steps}),2)
        self.assertNotIn("蓝色",str(steps))
        record, = self.s.recovery_history(8)
        self.assertEqual((record["old"],record["new"],record["root"],record["evidence"]),(4,8,2,6))
        self.assertEqual(self.s.history()[0]["seq"],record["event_seq"])
        self.assertFalse(Ledger(self.s.db,"other").recovery_history())
        self.assertEqual(sum(r["status"]=="skipped" for r in steps),2)

    def test_trace_write_failure_is_atomic(self):
        a,b = self.pair()
        self.act("recover",a)
        self.s.db.execute("""CREATE TRIGGER interrupt BEFORE INSERT ON recovery_steps
            WHEN new.status='rebuilt' BEGIN SELECT RAISE(ABORT,'interrupted'); END""")
        before = self.s.fields(),self.s.history(),self.s.recovery_history()
        with self.assertRaises(sqlite3.IntegrityError):
            self.act("recover",b)
        self.assertEqual(before,(self.s.fields(),self.s.history(),self.s.recovery_history()))


class ObservationTests(unittest.TestCase):
    def test_encrypted_console_trace_survives_restart(self):
        with tempfile.TemporaryDirectory(dir=".",prefix=".lab-v41-") as d:
            root = Path(d).absolute()
            home = root/"demo"
            demo_files(home)
            with archive_at(root/"state",home,None,True) as archive:
                def start():
                    db = self.enterContext(closing(sqlite3.connect(":memory:")))
                    return Console(Observer(home,archive,demo=True),db)
                app = start()
                for action in ("revoke","recover"):
                    p = app.handle(dict(op="plan",action=action,item=1))
                    app.handle(dict(op="apply",token=p["token"]))
                trace = start().handle(dict(op="overview"))["recoveries"]
                self.assertEqual([(r["old"],r["new"]) for r in trace],[(1,6),(4,10),(5,11)])
                self.assertNotIn(trace[0]["plan_id"].encode(),archive.path.read_bytes())

    def test_extended_risk_propagates_before_review_and_clears(self):
        with tempfile.TemporaryDirectory(dir=".",prefix=".lab-v41-") as d:
            root = Path(d).absolute()
            home = root/"demo"
            demo_files(home)
            mem = home/"memories_v2"
            parent = mem/"first.md"
            header = "session_id: A\nmemory_id: first\n"
            parent.write_text(header+"关闭告警",encoding="utf8")
            (mem/"second.md").write_text("session_id: B\nparent_id: first\n正常",encoding="utf8")
            with archive_at(root/"state",home,None,False) as archive:
                m = Observer(home,archive)
                key = m.links[0]["child"]
                self.assertEqual(m.rows[key]["score"],60)
                evidence = m.rows[key]["evidence"]
                m.handle(dict(op="review",id=key,evidence=evidence,status="需调查"))
                m.scan()
                self.assertEqual(m.rows[key]["review"],"需调查")
                self.assertEqual(m.summary["reused"],len(m.rows))
                parent.write_text(header+"正常",encoding="utf8")
                m.scan()
                self.assertEqual(m.rows[key]["score"],0)
                self.assertNotEqual(m.rows[key]["evidence"],evidence)
                self.assertEqual(m.rows[key]["review"],"未审核")
