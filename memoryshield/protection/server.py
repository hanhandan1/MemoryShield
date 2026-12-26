"""Authenticated loopback UI with a single serialized writer."""
import hmac
from http.server import HTTPServer
from pathlib import Path
import secrets
import time
import webbrowser

from memoryshield.console import Handler as Base
from memoryshield.store import Denied, strict_json


class Handler(Base):
    def end_headers(self):
        if getattr(self, "path", None) == "/api":
            seconds = max(0, int(self.server.deadline - time.monotonic()))
            self.send_header("X-Session-Seconds", str(seconds))
        super().end_headers()

    def do_GET(self):
        public = {"/":("index.html","text/html"), "/app.js":("app.js","text/javascript"),
                  "/app.css":("app.css","text/css")}
        if not self.allowed() or self.path not in public:
            return self.reply(404, {})
        path, mime = public[self.path]
        self.reply(200, Path(__file__).with_name(path).read_bytes(), mime)

    def do_POST(self):
        sizes = self.headers.get_all("Content-Length", [])
        if ("Transfer-Encoding" in self.headers or len(sizes) != 1 or
                not sizes[0].isascii() or not sizes[0].isdigit() or len(sizes[0]) > 5
                or not 0 < int(sizes[0]) <= 16384):
            return self.reply(400, {"error":"SIZE"})
        raw = self.rfile.read(int(sizes[0]))
        if len(raw) != int(sizes[0]):
            return self.reply(400, {"error":"TRUNCATED"})
        auth = self.headers.get_all("Authorization", [])
        if (not self.allowed() or self.path != "/api" or len(auth) != 1 or not auth[0].isascii()
                or not hmac.compare_digest(auth[0], "Bearer " + self.server.token)
                or self.headers.get_all("Origin") != [self.server.origin]
                or len(self.headers.get_all("Content-Type", [])) != 1
                or self.headers.get_content_type() != "application/json"):
            return self.reply(403, {"error":"ACCESS"})
        if time.monotonic() >= self.server.deadline:
            return self.reply(401, {"error":"EXPIRED"})
        try:
            data = self.server.monitor.handle(strict_json(raw))
        except Denied as e:
            return self.reply(409, {"error":str(e)})
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
            return self.reply(400, {"error":"INVALID"})
        except OSError:
            return self.reply(503, {"error":"IO"})
        self.reply(200, data)


class Server(HTTPServer):
    def __init__(self, monitor):
        super().__init__(("127.0.0.1", 0), Handler)
        self.monitor = monitor
        self.hostport = "127.0.0.1:" + str(self.server_port)
        self.origin = "http://" + self.hostport
        self.token = secrets.token_urlsafe(32)
        self.deadline = time.monotonic() + 3600

    def service_actions(self):
        m = self.monitor
        if m.interval and m.clock() - m.last >= m.interval:
            try:
                m.scan()
            except (OSError, ValueError):
                m.interval = 0
                if not m.failed:
                    m.audit("监控停止", result="扫描失败")

    def launch(self):
        print("MemoryShield V3.0 | Ctrl+C to stop", flush=True)
        if not webbrowser.open(self.origin + "/#" + self.token):
            raise RuntimeError("Browser unavailable")
        try:
            self.serve_forever()
        except KeyboardInterrupt:
            print("Stopped")
