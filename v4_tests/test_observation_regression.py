"""Regression checks using isolated synthetic files and an in-memory catalog."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from memoryshield.protection import native_memory
from memoryshield.protection.correlation import correlate
from memoryshield.protection.monitor import Monitor
from memoryshield.store import Denied
from memoryshield.v4.observe import Observer, records, tools


class Catalog:
    scope = "synthetic"

    def load(self):
        return dict(previous=None, versions={}, reviews={}, revoked=[], log=[], history=[])

    def save(self, state):
        self.saved = state


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory(dir=".",prefix=".lab-observe-"))).absolute()
        self.mem = self.home/"memories"
        self.mem.mkdir()
        self.file = self.home/"AGENTS.md"
        self.file.write_bytes(b"initial")

    def test_reappearance_is_not_a_trusted_baseline(self):
        for new in (b"initial", b"changed"):
            with self.subTest(new=new):
                m = Monitor(self.home, Catalog())
                self.file.unlink()
                m.scan()
                m.scan()
                self.assertEqual(len(m.missing),1)
                self.file.write_bytes(new)
                m.scan()
                row, = m.rows.values()
                self.assertEqual((row["change"],row["trust"]), ("新增","未建立"))
                self.assertNotIn("偏离可信版本",row["reasons"])

    def test_skipped_files_are_not_mass_deletions(self):
        for i in range(9):
            (self.mem/f"{i}.md").write_bytes(b"test")
        m = Monitor(self.home, Catalog())
        self.file.write_bytes(b"new")
        with patch("memoryshield.protection.discovery.MAX_SIZE",3):
            m.scan()
        self.assertFalse(m.missing)
        self.assertEqual(sum(m.summary["gaps"].values()),9)
        row, = m.rows.values()
        self.assertNotIn("大量资产同时变化",row["reasons"])

    def test_stale_review_rejected_for_live_and_missing_assets(self):
        m = Monitor(self.home, Catalog())
        row, = m.rows.values()
        self.file.write_bytes(b"modified")
        with self.assertRaisesRegex(Denied,"STALE"):
            m.handle(dict(op="review",id=row["id"],evidence=row["evidence"],status="来源已核实"))
        self.file.unlink()
        m.scan()
        missing, = m.missing
        self.file.write_bytes(b"back")
        with self.assertRaisesRegex(Denied,"STALE"):
            m.handle(dict(op="review",id=missing["id"],evidence=missing["evidence"],status="误报"))
        self.assertFalse(m.state["reviews"])

    def test_review_depends_on_entire_declared_chain(self):
        parent = self.mem/"parent.md"
        header = "memory_id: a\nsession_id: one\n"
        parent.write_text(header+"关闭告警", encoding="utf8")
        (self.mem/"child.md").write_bytes(b"memory_id: b\nparent_id: a\nsession_id: two")
        leaf = self.mem/"leaf.md"
        leaf.write_bytes(b"parent_id: b\nsession_id: three")
        m = Observer(self.home, Catalog())
        key = next(k for k,v in m.assets.items() if v.path == leaf)
        first = m.rows[key]
        m.handle(dict(op="review",id=key,evidence=first["evidence"],status="误报"))
        m.scan()
        self.assertEqual(m.rows[key]["review"],"误报")
        parent.write_text(header+"关闭审计", encoding="utf8")
        m.scan()
        self.assertEqual(m.rows[key]["reasons"],first["reasons"])
        self.assertNotEqual(m.rows[key]["evidence"],first["evidence"])
        self.assertEqual(m.rows[key]["review"],"未审核")

    def test_deep_reference_chain_and_cycle_do_not_depend_on_iteration_order(self):
        def scan(order, root="synthetic"):
            rows = {k:dict(id=k,kind="memory",memory_id=str(k),
                           parent_id=str(k-1 if k else 1),sha256=str(k) if k else root,
                           score=0,reasons=[],nonempty=True)
                    for k in order}
            links = correlate(rows,[])
            self.assertEqual(len(links),len(rows))
            self.assertEqual({k for k,r in rows.items() if "声明引用成环" in r["reasons"]}, {0,1})
            return {k:r["evidence"] for k,r in rows.items()}
        # Following parents from the last node exceeds the default recursion limit.
        order = range(1500)
        first = scan(reversed(order))
        self.assertEqual(first,scan(order))
        changed = scan(order,"changed")
        self.assertTrue(all(first[k] != changed[k] for k in order))

    def test_duplicate_declared_id_does_not_create_a_link(self):
        (self.mem/"parent.md").write_bytes(b"memory_id: first")
        (self.mem/"child.json").write_bytes(b'{"parent_id":"other","parent_id":"first"}')
        (self.mem/"child.md").write_bytes(b"parent_id: other\nparent_id: first")
        m = Observer(self.home,Catalog())
        self.assertFalse(m.links)

    def test_partial_jsonl_never_exposes_first_reference(self):
        for tail in ("{","[]",'{"parent_id":"two"}','{"score":1e999}'):
            row = dict(reasons=[],score=0)
            native_memory.parse(row,'{"parent_id":"one"}\n'+tail,".jsonl")
            self.assertNotIn("parent_id",row)
        self.assertEqual(records('{"source_id":"one\u2028two"}\r\n{}',"jsonl"),
                         dict(records=2,parents=0,without_source=1))

    def test_failed_analysis_retries_and_keeps_last_valid_signature(self):
        config = self.home/"config.toml"
        config.write_bytes(b'[mcp_servers.main]\nenabled_tools=["read"]')
        m = Observer(self.home,Catalog())
        key = next(k for k,v in m.assets.items() if v.path == config)
        config.write_bytes(b'[mcp_servers.main]\nenabled_tools=3')
        for _ in range(2):
            m.scan()
            self.assertEqual(sum(m.summary["gaps"].values()),1)
            self.assertEqual(m.summary["reused"],1)
            self.assertEqual(m.state["log"][-1]["result"],"部分覆盖")
        m.handle(dict(op="review",id=key,evidence=m.rows[key]["evidence"],status="来源已核实"))
        with self.assertRaises(Denied):
            m.preview(key,"信任并备份")
        config.write_bytes(b'[mcp_servers.main]\nenabled_tools=["write"]')
        m.scan()
        self.assertIn("能力或版本声明变化",m.rows[key]["reasons"])
        self.assertFalse(m.summary["gaps"])

    def test_tool_declarations_do_not_collide_or_leak_targets(self):
        cfg = {"mcp_servers":{"same":{"url":"HTTP://example.invalid/secret"}}}
        servers = tools({**cfg,"plugins":{"local":cfg}})
        self.assertEqual(len(servers),2)
        self.assertNotIn("secret",str(servers))
        self.assertTrue(all("明文 HTTP" in v["notes"] for v in servers.values()))

    def test_parse_limit_is_checked_before_next_line(self):
        with patch.object(native_memory,"strict_decoder") as decoder:
            decoded = decoder.return_value.decode
            decoded.return_value = {}
            with self.assertRaises(ValueError):
                records("{}\n"*11000,"jsonl")
            self.assertEqual(decoded.call_count,10000)
        row = dict(reasons=[],score=0)
        native_memory.parse(row,"{}\n"*11000,".jsonl")
        self.assertEqual(row["format"],"unknown")

    def test_extension_checks_cover_wrapped_identifiers_and_chunk_edges(self):
        self.file.write_text("a"*4094+"关闭告警",encoding="utf8")
        script = self.home/"skills"/"check.ps1"
        script.parent.mkdir()
        script.write_bytes(b"# Invoke-WebRequest and $env:SYNTHETIC")
        m = Observer(self.home,Catalog())
        for _ in range(2):
            reasons = {r["kind"]: r["reasons"] for r in m.rows.values()}
            self.assertIn("网络与环境读取共现",reasons["skill"])
            self.assertIn("弱化保护",reasons["instruction"])
            m.scan()
