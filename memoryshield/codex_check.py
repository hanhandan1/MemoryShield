"""Run an ephemeral real Codex app-server client without sending a model turn."""
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from . import Shield
from .console import Console
import secrets
from contextlib import ExitStack
from .demo import record

ROOT = Path(__file__).resolve().parents[1]


def verify():
    exe = shutil.which("codex")
    if not exe:
        raise RuntimeError("Codex CLI not installed")
    with tempfile.TemporaryDirectory(prefix=".lab-", dir=ROOT) as tmp, ExitStack() as stack:
        folder = Path(tmp)
        db = folder / "test.sqlite3"
        with Shield(db, ("local","P","owner")) as s:
            record(s, "language", "中文", "user/lang/1")
        env = {k:v for k,v in os.environ.items() if k.upper() in {
            "SYSTEMROOT","PATH","TEMP","TMP","APPDATA","LOCALAPPDATA","WINDIR","USERPROFILE",
            "PATHEXT","COMSPEC","PROGRAMFILES","PROGRAMFILES(X86)","PROGRAMDATA","HOMEDRIVE","HOMEPATH"}}
        env.update(CODEX_HOME=tmp, PYTHONUTF8="1", OTEL_SDK_DISABLED="true")
        server = stack.enter_context(Console(db,tool_token=secrets.token_hex(32)))
        broker = threading.Thread(target=server.serve_forever,daemon=True)
        broker.start()
        stack.callback(broker.join)
        stack.callback(server.shutdown)
        env.update(MEMORYSHIELD_PORT=str(server.server_port), MEMORYSHIELD_TOOL_TOKEN=server.tool_token)
        cfg = "[analytics]\nenabled = false\n[mcp_servers.memoryshield]\n"
        cfg += "command = " + json.dumps(sys.executable) + "\n"
        cfg += "cwd = " + json.dumps(str(ROOT)) + "\n"
        cfg += "args = " + json.dumps(["-B","-m","memoryshield.relay"]) + "\n"
        cfg += 'env_vars = ["MEMORYSHIELD_PORT","MEMORYSHIELD_TOOL_TOKEN"]\n'
        (folder / "config.toml").write_text(cfg, encoding="utf8")
        proc = subprocess.Popen([exe,"app-server","--stdio"],cwd=folder,env=env,
                                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        incoming = queue.Queue()

        def read():
            for line in proc.stdout:
                incoming.put(json.loads(line))
            incoming.put(None)

        worker = threading.Thread(target=read, daemon=True)
        worker.start()
        seq = 0

        def send(method, params, notify=False):
            nonlocal seq
            seq += 1
            msg = dict(jsonrpc="2.0", method=method, params=params)
            if not notify:
                msg["id"] = seq
            proc.stdin.write((json.dumps(msg) + "\n").encode())
            proc.stdin.flush()
            if notify:
                return
            deadline = time.monotonic()+25
            while time.monotonic() < deadline:
                try:
                    r = incoming.get(timeout=max(.01,deadline-time.monotonic()))
                except queue.Empty:
                    break
                if r is None:
                    raise RuntimeError("Codex exited during " + method)
                if r.get("id") == seq and "method" not in r:
                    if "error" in r:
                        raise RuntimeError(method + ": " + r["error"]["message"][:250])
                    return r["result"]
            raise TimeoutError(method)

        try:
            send("initialize",{"clientInfo":{"name":"memoryshield_check","version":"1.0"},
                               "capabilities":{"experimentalApi":True}})
            send("initialized",{},True)
            thread = send("thread/start",{"cwd":tmp, "ephemeral":True, "sandbox":"read-only",
                                         "approvalPolicy":"never"})["thread"]["id"]
            status = send("mcpServerStatus/list",{"threadId":thread,"serverName":"memoryshield"})
            servers = [x for x in status["data"] if x["name"]=="memoryshield"]
            expected = {"get_status","recall","propose_memory"}
            if len(servers)!=1 or set(servers[0]["tools"])!=expected:
                raise RuntimeError("Tool discovery failed")
            print("Codex tools:", sorted(expected))

            def call(tool, **args):
                res=send("mcpServer/tool/call",dict(server="memoryshield",tool=tool,
                                                   threadId=thread,arguments=args))
                if res.get("isError"):
                    raise RuntimeError(tool + " rejected")
                return json.loads(res["content"][0]["text"])

            if not call("get_status")["available"]:
                raise RuntimeError("Scope unavailable")
            if call("propose_memory",key="language",type="preference",content="unconfirmed")["state"]!="QUARANTINED":
                raise RuntimeError("Proposal must be quarantined")
            if [r["body"] for r in call("recall",query="")["items"]] != ["中文"]:
                raise RuntimeError("Recall mismatch")
            with Shield(db, server.scope) as s:
                root = s.head("language")["current_id"]
                s.revoke(root, s.approve("revoke",root))
            if call("recall",query="")["items"]:
                raise RuntimeError("Revoked result returned")
            print("PASS: relay, quarantine, current value, post-revocation recall. No model turn.")
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=5)
            worker.join(timeout=3)
            proc.stdout.close()


if __name__=="__main__":
    verify()
