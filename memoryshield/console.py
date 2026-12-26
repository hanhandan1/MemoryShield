"""Authenticated loopback management console. No access through the MCP tool list."""
import argparse
import hmac
import os
from .mcp import call
import math
import secrets
import sqlite3
import tempfile
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import Denied, Shield
from .authority import Authority
from .demo import record
from .capture import Recorder
from .store import encode, require, strict_json, valid

ROOT = Path(__file__).parent


def seed(s):
    require(not s.one("SELECT 1 FROM nodes WHERE s=?"), "NOT_EMPTY")
    a = record(s, "A", "中文", "user/lang/1", kind="preference")["id"]
    b = record(s, "B", "8080", "guide/port/1")["id"]
    record(s, "B", "8080", "verified/port/1", support=True)
    recorder = Recorder()
    recorder.run(s,"C",[a,b])
    recorder.run(s,"D",[a],operator="copy")
    s.propose("E","未经确认的建议")


def overview(s):
    with s.transaction():
        state = s.status()
        nodes, parents = s.graph()
        blocked = {r["id"]:r["reason"] for r in s.sql("SELECT * FROM blocked WHERE s=?")}
        heads = {r[0] for r in s.sql("SELECT current_id FROM heads WHERE s=?")}
        good = {} if state["frozen"] else s.eligible()
        rows = []
        for i, r in nodes.items():
            if i in blocked:
                status = blocked[i]
            elif i not in good:
                status = "INACTIVE"
            elif r["kind"]=="source":
                status = "SOURCE"
            elif i in heads:
                status = "LIVE"
            else:
                status = "SUPPORT"
            rows.append(dict(id=i, seq=r["seq"], key=r["k"], kind=r["kind"], origin=r["origin"],
                             body=r["body"] if status in ("LIVE","SUPPORT") else None,
                             status=status, coverage=r["coverage"], revision=r["revision"],
                             parents=parents[i]))
        incidents = [dict(r) for r in s.sql("SELECT id,root,epoch FROM incidents WHERE s=? ORDER BY epoch DESC")]
        audit = [dict(r) for r in s.sql("""SELECT action,actor,rev,at FROM audit WHERE s=?
                                       ORDER BY rowid DESC LIMIT 40""")]
        return dict(state=state, rows=rows, incidents=incidents, audit=audit)


def dispatch(s, auth, msg):
    require(type(msg) is dict)
    op = msg.get("op")
    if op=="overview":
        return overview(s)
    if op=="commit":
        ticket = msg["ticket"]
        payload = auth.verify(s,"console",ticket)
        purpose, data = payload["purpose"], payload["data"]
        # One signed preview maps to one durable operation, even for concurrent retries.
        request = "console/" + ticket["claims"]["nonce"]
        approval = s.approve(purpose, data, deadline=ticket["claims"]["expires"])
        try:
            if purpose=="confirm":
                return s.confirm(data,approval,request=request)
            if purpose=="revoke":
                return s.revoke(data,approval,request=request)
            return s.apply_recovery(data,approval,request=request)
        finally:
            s.withdraw(approval)
    if op=="replay":
        return s.replay(s.event(valid(msg["id"])))
    if op=="confirm":
        require(type(msg.get("support")) is bool)
        data = s.decision(msg["key"],msg["value"],msg["origin"],
                          kind=msg["kind"],support=msg["support"])
        display = data
    elif op=="revoke":
        data = valid(msg["id"])
        ids = s.preview_revoke(data)
        display = [dict(key=n["k"],origin=n["origin"],seq=n["seq"]) for n in map(s.node,ids)]
    elif op=="recover":
        data = s.preview_recovery(msg["id"])
        display = [{"key":key,"revision":action["revision"],"reason":action["reason"],
                    "candidate":s.node(action["candidate"])["body"] if action["candidate"] else None}
                   for key,action in data["actions"].items()]
    else:
        raise Denied("INVALID")
    ticket = auth.issue(s,"console",dict(purpose=op,data=data))
    return dict(display=display,ticket=ticket)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self, *args):
        pass  # Never log credentials or memory text.

    def reply(self, code, data, mime="application/json"):
        raw = data if isinstance(data,bytes) else encode(data).encode()
        self.send_response(code)
        self.send_header("Content-Type",mime+"; charset=utf-8")
        self.send_header("Content-Length",str(len(raw)))
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Content-Security-Policy","default-src 'none'; connect-src 'self'; "
                         "script-src 'self'; style-src 'self'; frame-ancestors 'none'; "
                         "base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(raw)

    def allowed(self):
        return self.headers.get_all("Host")==[self.server.hostport]

    def do_GET(self):
        public = {"/":("admin.html","text/html"),"/ui.js":("ui.js","text/javascript"),
                  "/ui.css":("ui.css","text/css")}
        if not self.allowed() or self.path not in public:
            return self.reply(404,{})
        path, mime = public[self.path]
        self.reply(200,(ROOT/path).read_bytes(),mime)

    def do_POST(self):
        # Drain bounded input before closing a rejected HTTP/1.0 connection on Windows.
        sizes = self.headers.get_all("Content-Length",[])
        if ("Transfer-Encoding" in self.headers or len(sizes)!=1 or len(sizes[0])>8
                or not sizes[0].isascii() or not sizes[0].isdigit()):
            return self.reply(400,{"error":"LENGTH"})
        n = int(sizes[0])
        if not 0<n<=524288:
            return self.reply(413,{"error":"SIZE"})
        raw = self.rfile.read(n)
        if len(raw)!=n:
            return self.reply(400,{"error":"TRUNCATED"})
        bearer = self.headers.get("Authorization","")
        tools = self.path == "/tools"
        admin_token, authority, deadline = self.server.session
        secret = self.server.tool_token if tools else admin_token
        allowed_origin = ("Origin" not in self.headers if tools else
                          self.headers.get_all("Origin")==[self.server.origin])
        if (not self.allowed() or self.path not in ("/tools", "/api") or not allowed_origin
                or not secret or len(self.headers.get_all("Authorization",[])) != 1
                or not bearer.isascii() or not hmac.compare_digest(bearer,"Bearer "+secret)):
            return self.reply(403,{"error":"ACCESS"})
        if not tools and self.server.timer() >= deadline:
            return self.reply(401,{"error":"SESSION_EXPIRED"})
        if len(self.headers.get_all("Content-Type",[])) != 1 or self.headers.get_content_type()!="application/json":
            return self.reply(415,{"error":"JSON_REQUIRED"})
        try:
            msg = strict_json(raw)
            with Shield(self.server.dbpath,self.server.scope,actor="tool" if tools else "console",
                        cursor_key=self.server.cursor_key, open_mode="rw") as s:
                if tools:
                    require(type(msg) is dict and set(msg)=={"name","arguments"})
                    data = call(s,msg["name"],msg["arguments"])
                else:
                    data = dispatch(s,authority,msg)
                    if msg["op"]=="overview":
                        remaining=math.ceil(deadline-self.server.timer())
                        if remaining<=0 or admin_token!=self.server.token:
                            return self.reply(401,{"error":"SESSION_EXPIRED"})
                        data["session_seconds"]=remaining
            self.reply(200,data)
        except Denied as e:
            self.reply(400 if str(e)=="INVALID" else 409,{"error":str(e)})
        except (KeyError,ValueError,TypeError,RecursionError,OverflowError):
            self.reply(400,{"error":"INVALID"})
        except sqlite3.Error:
            self.reply(503,{"error":"STORAGE"})


class Console(ThreadingHTTPServer):
    daemon_threads = False

    def __init__(self, path, project="P", demo=False, *, tool_token=None,
                 session_minutes=60, timer=time.monotonic):
        require(type(session_minutes) is int and 1 <= session_minutes <= 1440)
        self.timer = timer
        self.session_seconds = session_minutes * 60
        if tool_token is not None:
            require(len(tool_token)==64 and tool_token.isalnum() and tool_token.isascii(), "TOOL_TOKEN")
        self.tool_token = tool_token
        self.cursor_key = secrets.token_bytes(32)
        self.dbpath = path
        self.scope = ("local", valid(project), "owner")
        with Shield(path,self.scope,actor="console") as s:
            if demo:
                seed(s)
        self.rotate_session()
        super().__init__(("127.0.0.1",0),Handler)
        self.hostport = "127.0.0.1:"+str(self.server_port)
        self.origin = "http://"+self.hostport

    def rotate_session(self):
        self.session = (secrets.token_urlsafe(32), Authority(secrets.token_bytes(32)),
                        self.timer() + self.session_seconds)

    @property
    def token(self):
        return self.session[0]

    def _renew_on_enter(self):
        for _ in sys.stdin:
            self.rotate_session()
            if not webbrowser.open(self.origin+"/#"+self.token):
                print("Browser unavailable. Press Enter to retry.", flush=True)

    def launch(self):
        print("MemoryShield ·",self.origin,"· Ctrl+C to stop",flush=True)
        if not webbrowser.open(self.origin+"/#"+self.token):
            raise RuntimeError("Could not open the default browser")
        if sys.stdin.isatty():
            print("Press Enter here to renew the admin session and invalidate old tabs.",flush=True)
            threading.Thread(target=self._renew_on_enter,daemon=True).start()
        try:
            self.serve_forever()
        except KeyboardInterrupt:
            print("Stopped")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--db",type=Path,help="Omit to start an isolated demo")
    parser.add_argument("--project",default="P")
    parser.add_argument("--session-minutes",type=int,default=60,help="Admin session lifetime, 1 to 1440")
    args = parser.parse_args()
    if args.db:
        with Console(args.db,args.project,session_minutes=args.session_minutes,tool_token=os.environ.pop("MEMORYSHIELD_TOOL_TOKEN",None)) as app:
            app.launch()
    else:
        with tempfile.TemporaryDirectory(dir=".",prefix=".lab-") as d:
            with Console(Path(d)/"sandbox.sqlite3",args.project,demo=True,session_minutes=args.session_minutes) as app:
                app.launch()


if __name__=="__main__":
    main()
