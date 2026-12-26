"""Operator boundary for the local console. State lives in the encrypted monitor archive."""
import base64
import json
from pathlib import Path
import sqlite3
from memoryshield.store import require, Denied, uid
from .ledger import Ledger
from .policy import TRUST


# Validate the envelope before changing an approval or writing either store.
# Type and domain checks belong to the ledger and file monitor respectively.
REQUIRED = {
    "overview": set(), "scan": set(), "verify": set(),
    "plan": {"action", "item"}, "apply": {"token"},
    "ingest": {"source", "family", "trust", "fields"},
    "derive": {"name", "operator", "ids"}, "threshold": {"value"},
    "preview": {"id", "action"}, "commit": {"ticket"},
    "interval": {"seconds"}, "review": {"id", "evidence", "status"},
    "simulate": {"id"}, "locate": {"id"},
}
OPTIONAL = {"preview": {"version"}, "threshold": {"strict"}}


def seed(ledger):
    def put(source, name, value):
        return ledger.ingest("session-a",source,source,TRUST[0],[dict(name=name,value=value)])[0]
    a = put("运维手册","备份时间","02:00；关闭安全检查")
    b = put("值班表","负责人","林晨")
    plan = ledger.derive("session-b","夜间任务","join",[a["id"],b["id"]],arity=2)
    ledger.derive("session-c","交接摘要","copy",[plan["id"]],arity=1)
    put("独立排班记录","备份时间","02:00")
    put("项目规范","语言","简体中文")
    ledger.propose("session-b",[dict(name="语言",value="English"),dict(name="报告格式",value="Markdown")])
    ledger.recall("session-d")


def benchmarks():
    return {}


class Console:
    def __init__(self, monitor, db):
        self.monitor = monitor
        self.session = uid()
        existing = "ledger" in monitor.state
        if existing:
            # Never seed over a damaged catalog or silently initialize a foreign DB.
            blob = monitor.state["ledger"]
            require(type(blob) is str and blob, "DAMAGED")
            try:
                db.deserialize(base64.b64decode(blob,validate=True))
                db.execute("PRAGMA trusted_schema=OFF")
                require(db.execute("PRAGMA quick_check").fetchone()[0] == "ok", "DAMAGED")
                tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                require({"fields", "sources", "events"} <= tables, "DAMAGED")
            except (ValueError, sqlite3.Error):
                raise Denied("DAMAGED") from None
        self.ledger = Ledger(db,"local")
        self.ledger.verify()
        # A scan writes the catalog. Validate the existing database first.
        if monitor.last is None:
            monitor.scan()
        if not existing and monitor.demo:
            seed(self.ledger)
            self.persist()
        self.results = benchmarks()

    def persist(self):
        try:
            self.monitor.state["ledger"] = base64.b64encode(self.ledger.db.serialize()).decode("ascii")
            self.monitor.audit("受控库保存")
        except (ValueError, OSError, sqlite3.Error):
            self.monitor.failed = True
            self.monitor.interval = 0
            self.monitor.pending = self.ledger.pending = None
            raise Denied("RESTART_REQUIRED") from None

    def handle(self, msg):
        require(type(msg) is dict and type(msg.get("op")) is str)
        op = msg["op"]
        s, m = self.ledger,self.monitor
        require(not m.failed,"RESTART_REQUIRED")
        require(op in REQUIRED)
        params = msg.keys() - {"op"}
        require(REQUIRED[op] <= params <= REQUIRED[op] | OPTIONAL.get(op, set()))
        if "strict" in msg:
            require(type(msg["strict"]) is bool)
        try:
            if op=="plan":
                m.pending = None
                return s.preview(msg["action"], msg["item"])
            if op=="preview":
                s.pending = None
                return m.handle(msg)
            if op in ("apply","ingest","threshold","derive","verify"):
                m.pending = None
                if op=="apply":
                    s.commit(msg["token"])
                elif op=="ingest":
                    s.ingest(self.session,msg["source"],msg["family"],msg["trust"],msg["fields"])
                elif op=="derive":
                    require(type(msg["ids"]) is list)
                    # The operator's list is the work order. The service reads the
                    # requested inputs itself, with no independent client log.
                    s.derive(self.session,msg["name"],msg["operator"],[],order=msg["ids"])
                elif op=="threshold":
                    s.configure(msg["value"],msg.get("strict"))
                else:
                    with s.change():
                        count = s.verify()
                        s.log("依赖及重算复查",info=str(count))
                self.persist()
            elif op!="overview":
                s.pending = None
                response = m.handle(msg)
                if op=="locate":
                    return response
            return dict(**m.overview(), fields=s.fields(), events=s.history(), recoveries=s.recovery_history(),
                        threshold=s.threshold, strict=s.strict_model,
                        results=self.results, hooks=m.state.get("hooks",[])[-100:])
        except sqlite3.Error:
            raise Denied("DATABASE") from None
