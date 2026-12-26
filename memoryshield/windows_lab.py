"""Synthetic T20 harness. No real database or reusable secret is accepted."""
from contextlib import ExitStack
import io
import json
import shutil
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__" and __package__ is None:
    sys.path.insert(0,str(ROOT))

from memoryshield import Shield
from memoryshield.authority import Authority, create_key
from memoryshield.console import Console
from memoryshield.demo import record
from memoryshield.mcp import serve
from memoryshield.relay import Relay

ACCOUNT = "MSShieldLab"


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def identity():
    import ctypes
    buf = ctypes.create_unicode_buffer(257)
    n = ctypes.c_ulong(len(buf))
    check(ctypes.windll.advapi32.GetUserNameW(buf,ctypes.byref(n)), "Account lookup failed")
    return buf.value.casefold()


def broker(folder, port):
    """Only the owner process sees the test key. Control is a one-shot local test channel."""
    with socket.create_connection(("127.0.0.1",port), timeout=60) as conn, ExitStack() as stack:
        path = folder/"lab.sqlite3"
        key = folder/"test.key"
        create_key(key)
        auth = Authority(key.read_bytes())
        s = stack.enter_context(Shield(path,("local","P","owner")))
        node = record(s,"language","中文","fixture/1")
        auth.verify(s,"ledger-v1",auth.anchor(s))
        app = stack.enter_context(Console(path,tool_token=secrets.token_hex(32)))
        worker = threading.Thread(target=app.serve_forever,args=(.02,),daemon=True)
        worker.start()
        stack.callback(worker.join)
        stack.callback(app.shutdown)
        info = dict(port=app.server_port,token=app.tool_token,folder=folder.name)
        conn.sendall(json.dumps(info).encode()+b"\n")
        check(conn.recv(1)==b"R","Revoke request missing")
        s.revoke(node["source"],s.approve("revoke",node["source"]))
        conn.sendall(b"R")
        check(conn.recv(1)==b"Q","Shutdown missing")


def denied_operations(folder):
    denied = {}
    for name in ("lab.sqlite3","test.key"):
        for mode in ("rb","r+b"):
            try:
                with (folder/name).open(mode):
                    denied[name+"/"+mode] = False
            except PermissionError:
                denied[name+"/"+mode] = True
    try:
        list(folder.iterdir())
        denied["list"] = False
    except PermissionError:
        denied["list"] = True
    try:
        with (folder/"client-write-probe").open("xb"):
            denied["create"] = False
    except PermissionError:
        denied["create"] = True
    return denied


def exercise(conn, folder, info):
    """Send actual JSON-RPC requests through the same STDIO adapter the client uses."""
    relay = Relay(info["port"],info["token"])
    denied = denied_operations(folder)

    def send(name, **args):
        messages = [
            dict(jsonrpc="2.0",id=1,method="initialize",params={"protocolVersion":"2025-06-18"}),
            dict(jsonrpc="2.0",method="notifications/initialized"),
            dict(jsonrpc="2.0",id=2,method="tools/call",params=dict(name=name,arguments=args))]
        source = io.BytesIO(b"".join(json.dumps(m).encode()+b"\n" for m in messages))
        result = io.BytesIO()
        serve(relay,source,result)
        response = json.loads(result.getvalue().splitlines()[-1])["result"]
        check(not response["isError"],"Tool call failed")
        return json.loads(response["content"][0]["text"])

    check(send("get_status")["available"],"Scope unavailable")
    check(send("propose_memory",key="draft",content="example",type="fact")["state"]=="QUARANTINED",
          "Draft escaped")
    check([x["body"] for x in send("recall",query="")["items"]]==["中文"],"Unexpected initial state")
    conn.sendall(b"R")
    check(conn.recv(1)==b"R" and not send("recall",query="")["items"],"Post-revocation read failed")
    conn.sendall(b"Q")
    return dict(denied=denied,tools=True,after_revoke_empty=True)


def listen():
    sock = socket.socket()
    if hasattr(socket,"SO_EXCLUSIVEADDRUSE"):
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
    sock.bind(("127.0.0.1",0))
    sock.listen(1)
    return sock


def receive(listener, process, folder_name=None):
    timeout = time.monotonic()+110
    listener.settimeout(.5)
    while time.monotonic()<timeout:
        try:
            conn,_ = listener.accept()
            break
        except socket.timeout:
            if process.poll() is not None:
                raise RuntimeError("Provisioning or owner stopped with code "+str(process.returncode))
    else:
        raise TimeoutError("Owner process unavailable")
    with conn:
        conn.settimeout(15)
        with conn.makefile("rb") as stream:
            info=json.loads(stream.readline(1024))
        name=info["folder"]
        if folder_name.startswith(".lab-ms-t20-"):
            check(name.startswith(".lab-data-") and Path(name).name==name, "Unexpected lab folder")
            target=ROOT/folder_name/name
        else:
            check(name==folder_name, "Unexpected test directory")
            target=ROOT/name
        return exercise(conn,target,info)


def control():
    """Run the identical workflow without separate identities as a negative control."""
    with tempfile.TemporaryDirectory(dir=ROOT,prefix=".lab-") as tmp, listen() as listener:
        path = Path(tmp)
        with subprocess.Popen([sys.executable,"-I","-B","-S",str(Path(__file__).resolve()),
                               "control-owner",path.name,str(listener.getsockname()[1])]) as proc:
            result=receive(listener,proc,path.name)
            check(proc.wait(timeout=15)==0,"Owner failed")
        check(not any(result["denied"].values()),"Unexpected negative control result")
        return dict(status="NOT_ISOLATED",**result)


def validate_name(name):
    check(name.startswith(".lab-ms-t20-") and len(name)==44 and
          all(c in "0123456789abcdef" for c in name[12:]), "Invalid lab directory")


def windows():
    check(sys.platform=="win32" and identity()!=ACCOUNT.casefold(),"Requires distinct Windows client")
    name = ".lab-ms-t20-"+secrets.token_hex(16)
    validate_name(name)
    with listen() as listener:
        shell = shutil.which("pwsh.exe")
        check(shell is not None, "PowerShell 7 required")
        command = [shell,
                   "-NoProfile","-NonInteractive","-File",str(ROOT/"Start-IsolationLab.ps1"),
                   "-Port",str(listener.getsockname()[1]),"-Folder",name]
        with subprocess.Popen(command,cwd=ROOT) as proc:
            result=receive(listener,proc,name)
            check(proc.wait(timeout=45)==0,"Owner failed or account not disabled")
    check(all(result["denied"].values()),"Client can access the synthetic vault")
    return dict(status="ISOLATED_IN_LAB",account_disabled=True,**result)


def main():
    if sys.argv[1:] == ["--control"]:
        result=control()
    elif sys.argv[1:] == ["--windows"]:
        result=windows()
    elif len(sys.argv)==4 and sys.argv[1] in ("owner","control-owner"):
        kind,name,port = sys.argv[1:]
        check(Path(name).name==name and name.startswith(".lab-"),"Invalid path")
        if kind=="owner":
            validate_name(name)
            check(identity()==ACCOUNT.casefold(),"Wrong owner")
        folder=ROOT/name
        check(folder.is_dir() and not folder.is_symlink() and not any(folder.iterdir()),"Invalid vault")
        if kind=="owner":
            with tempfile.TemporaryDirectory(dir=folder,prefix=".lab-data-") as private:
                broker(Path(private),int(port))
        else:
            broker(folder,int(port))
        return
    else:
        raise SystemExit("Choose --control or --windows")
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
