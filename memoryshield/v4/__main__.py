"""Local lab console. Real files are always read-only."""
import argparse
from contextlib import closing, contextmanager
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile
import time
import webbrowser
from http.server import HTTPServer

from memoryshield.protection.__main__ import demo_files
from memoryshield.protection.baseline import Archive
from memoryshield.protection.discovery import codex_home, safe
from memoryshield.protection.server import Handler as Base
from memoryshield.store import digest, require, Denied
from ops.vault import exclusive_access
from .app import Console
from .observe import Observer


class Handler(Base):
    def do_GET(self):
        files = {"/":("index.html","text/html"),"/app.css":("app.css","text/css"),
                 "/app.js":("app.js","text/javascript")}
        if not self.allowed() or self.path not in files:
            return self.reply(404,{})
        name,mime = files[self.path]
        self.reply(200,Path(__file__).with_name(name).read_bytes(),mime)


class Server(HTTPServer):
    def __init__(self, console):
        super().__init__(("127.0.0.1",0), Handler)
        self.monitor = console
        self.hostport = "127.0.0.1:" + str(self.server_port)
        self.origin = "http://" + self.hostport
        self.token = secrets.token_urlsafe(32)
        self.deadline = time.monotonic()+3600

    def service_actions(self):
        m = self.monitor.monitor
        if not m.failed and m.interval and m.clock()-m.last >= m.interval:
            self.monitor.ledger.pending = None
            try:
                m.scan()
            except (ValueError,OSError):
                m.interval = 0
                m.failed = True

    def launch(self):
        print("MemoryShield 1.0 | Ctrl+C to stop",flush=True)
        if not webbrowser.open(self.origin+"/#"+self.token):
            raise RuntimeError("Browser unavailable")
        try:
            self.serve_forever()
        except KeyboardInterrupt:
            print("Stopped")


def archive_scope(home, user, demo):
    return digest(["MS4",str(home),str(user),demo])


@contextmanager
def archive_at(root, home, user, demo):
    scope = archive_scope(home, user, demo)
    folder = root/scope
    safe(folder,missing=True)
    folder.mkdir(parents=True,exist_ok=True)
    safe(folder/"catalog.lock",missing=True)
    with exclusive_access(folder/"catalog"):
        yield Archive(folder,scope)


def serve(home, directory, user=None, demo=False):
    with archive_at(directory,home,user,demo) as archive, closing(sqlite3.connect(":memory:")) as db:
        m = Observer(home,archive,user,demo=demo,restore=demo,defer_scan=True)
        with Server(Console(m,db)) as app:
            app.launch()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode",choices=["demo","serve","import-hooks","hook"])
    args = parser.parse_args()
    if args.mode=="demo":
        with tempfile.TemporaryDirectory(dir=".",prefix=".lab-v4-") as d:
            root = Path(d).absolute()
            home = root/"home"
            demo_files(home)
            (home/"config.toml").write_text('[mcp_servers.sample]\ncommand="example"\nenabled_tools=["read"]\n',encoding="utf8")
            serve(home,root/"state",demo=True)
        return
    root = Path(__file__).resolve().parents[2]/".ms4-state"
    home, user = codex_home(),Path.home()/".agents"/"skills"
    hook_root = root/"hook-scopes"/archive_scope(home,user,False)
    if args.mode=="hook":
        # Valid hook response only, with a separate redacted local event file.
        from .runtime import capture
        capture(hook_root,sys.stdin.buffer)
        print("{}")
        return
    if args.mode=="serve":
        serve(home,root,user)
    else:
        from .runtime import import_events
        with archive_at(root,home,user,False) as archive:
            print(import_events(hook_root,archive))


if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,sqlite3.Error,KeyError,TypeError,RecursionError) as exc:
        raise SystemExit("MemoryShield: "+(str(exc) if isinstance(exc,Denied) else type(exc).__name__)) from None
