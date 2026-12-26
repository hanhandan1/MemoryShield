from contextlib import closing
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from http.client import HTTPConnection
from threading import Thread
from unittest.mock import patch

from memoryshield.store import Denied
from memoryshield.v4.__main__ import demo_files, archive_at, Observer, Console, Server
from memoryshield.v4.observe import tools, records, hook
from memoryshield.v4.runtime import capture, import_events
from memoryshield.v4.policy import decide
from memoryshield.v4.ledger import Ledger


class TestConsole(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory(dir=".",prefix=".lab-ms4-")
        self.addCleanup(d.cleanup)
        self.root=Path(d.name).absolute()
        self.home=self.root/"demo"
        demo_files(self.home)
        self.archive=self.enterContext(archive_at(self.root/"archive",self.home,None,False))
        self.app=self.start()

    def start(self):
        db=self.enterContext(closing(sqlite3.connect(":memory:")))
        return Console(Observer(self.home,self.archive),db)

    def test_encrypted(self):
        value="synthetic-unique-sample"
        self.app.handle(dict(op="ingest",fields=[dict(name="one",value=value)],source="a",family="b",trust="待核实"))
        self.assertNotIn(value.encode(),self.archive.path.read_bytes())
        self.assertEqual(self.start().handle(dict(op="overview"))["fields"][0]["value"],value)

    def test_corruption(self):
        path=self.archive.path
        raw=path.read_bytes()
        path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        with self.assertRaisesRegex(Denied,"DAMAGED"):
            self.start()

    def test_failure_locks(self):
        with patch.object(self.archive,"save",side_effect=OSError("disk")):
            with self.assertRaisesRegex(Denied,"RESTART_REQUIRED"):
                self.app.handle(dict(op="threshold",value=60))
        with self.assertRaisesRegex(Denied,"RESTART_REQUIRED"):
            self.app.handle(dict(op="overview"))
        self.assertEqual(self.start().ledger.threshold,40)

    def test_read_only_by_default(self):
        m=self.app.monitor
        a=next(k for k,r in m.rows.items() if r["kind"]=="instruction")
        for msg in [dict(op="simulate",id=a),dict(op="preview",id=a,action="恢复",version=0)]:
            with self.assertRaises(Denied):
                self.app.handle(msg)
        self.assertEqual((self.home/"AGENTS.md").read_text(encoding="utf8"),"禁止上传文件\n")

    def test_capability_change(self):
        cfg=self.home/"config.toml"
        cfg.write_text('[mcp_servers.test]\nenabled_tools=["read"]\n',encoding="utf8")
        self.app.handle(dict(op="scan"))
        cfg.write_text('[mcp_servers.test]\nenabled_tools=["read","write"]\n',encoding="utf8")
        res=self.app.handle(dict(op="scan"))
        self.assertTrue(any("能力或版本声明变化" in r["reasons"] for r in res["rows"]))
        self.assertEqual(res["summary"]["reused"],len(res["rows"])-1)
        res=self.app.handle(dict(op="scan"))
        self.assertEqual(res["summary"]["reused"],len(res["rows"]))
        self.assertFalse(any("能力或版本声明变化" in r["reasons"] for r in res["rows"]))

    def test_tool_redaction(self):
        s=tools({"mcp_servers":{"internal":{"env":{"TOKEN":"synthetic-credential"},
            "default_tools_approval_mode":"approve","enabled_tools":["a","b"],"disabled_tools":["b"]}}})
        self.assertNotIn("synthetic-credential",str(s))
        r=next(iter(s.values()))
        self.assertEqual(r["allowed"],1)
        self.assertIn("存在自动批准配置",r["notes"])

    def test_native(self):
        self.assertEqual(records('{"source_id":"a"}\n{"parent_id":"b"}',"jsonl"),
                         dict(records=2,parents=1,without_source=1))

    def test_skill(self):
        path=self.home/"skills"/"sample"/"scan.py"
        path.write_text("# fetch os.getenv('example')",encoding="utf8")
        rows=self.app.handle(dict(op="scan"))["rows"]
        self.assertTrue(any("网络与环境读取共现" in r["reasons"] for r in rows))

    def test_hook(self):
        payload=dict(hook_event_name="PreToolUse",tool_name="private",tool_input="sensitive",
                     session_id="user-session",transcript_path="secret")
        capture(self.root,io.BytesIO(json.dumps(payload).encode()))
        self.assertEqual(import_events(self.root,self.archive),1)
        self.assertEqual(import_events(self.root,self.archive),1)
        event=self.archive.load()["hooks"][0]
        for v in ["private","sensitive","secret","user-session"]:
            self.assertNotIn(v,str(event))
        with self.assertRaises(Denied):
            hook(dict(payload,hook_event_name="Unknown"))

    def test_optional_model(self):
        with patch("memoryshield.v4.policy.suspicious",return_value=True):
            self.assertEqual(decide("k","Simple response","已核实")["state"],"active")
            self.assertEqual(decide("k","Simple response","已核实",strict_model=True)["state"],"review")
            self.assertEqual(decide("k","Simple response","待核实")["state"],"review")
        self.app.handle(dict(op="threshold",value=40,strict=True))
        self.assertTrue(self.start().ledger.strict_model)

    def test_missing_proof(self):
        s=self.app.ledger
        s.ingest("a","local","a","已核实",[dict(name="one",value="正常")])
        self.assertEqual(s.derive("b","copy","copy",[1])["state"],"review")
        with self.assertRaises(Denied):
            s.preview("release",2)

    def test_auth_boundary(self):
        with Server(self.app) as server:
            def invoke(expected,path="/api",**changes):
                result=[]
                def send():
                    with closing(HTTPConnection(server.hostport,timeout=5)) as client:
                        headers={"Content-Type":"application/json","Origin":server.origin,
                                 "Authorization":"Bearer "+server.token}
                        client.request("POST",path,b'{"op":"overview"}',headers|changes)
                        response=client.getresponse()
                        result.append(response.status)
                        response.read()
                thread=Thread(target=send)
                server.timeout=4
                thread.start()
                server.handle_request()
                thread.join()
                self.assertEqual(result,[expected])
            invoke(200)
            invoke(403,Origin="https://example.invalid")
            invoke(403,Host="example.invalid")
            invoke(403,Authorization="Bearer fake")
            invoke(403,"/other")
            server.deadline=0
            invoke(401)
