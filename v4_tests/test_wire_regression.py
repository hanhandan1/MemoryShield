"""Exercise bounded loopback requests and synthetic redacted hook imports."""
from contextlib import closing
from http.client import HTTPConnection
import io
import json
from pathlib import Path
import socket
import tempfile
from threading import Thread
import time
import unittest
from unittest.mock import Mock

from memoryshield.mcp import serve
from memoryshield.store import Denied, strict_json
from memoryshield.v4.__main__ import Server
from memoryshield.v4.runtime import capture, import_events


class RequestTests(unittest.TestCase):
    def test_ambiguous_json_rejected_including_nested_members(self):
        for packet in (b'{"op":"plan","op":"apply"}', b'{"x":[{"name":1,"name":2}]}',
                       b'{"score":NaN}', b'[Infinity]', b'[-Infinity]', b'[1e999]'):
            with self.subTest(packet=packet), self.assertRaises(ValueError):
                strict_json(packet)
        self.assertEqual(strict_json(b'{"x":[1.5,2,null]}'), {"x":[1.5,2,None]})

    def test_mcp_duplicate_does_not_interrupt_next_line(self):
        source = io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"ping","method":"ping"}\n'
                            b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n')
        sink = io.BytesIO()
        serve(None, source, sink)
        first, second = map(json.loads, sink.getvalue().splitlines())
        self.assertEqual(first["error"]["code"], -32700)
        self.assertEqual(second, {"jsonrpc":"2.0","id":2,"result":{}})

    def test_truncated_body_duplicate_headers_and_expiry(self):
        app = Mock()
        app.handle.return_value = {}
        app.monitor.failed = False
        app.monitor.interval = 0
        with Server(app) as server:
            worker = Thread(target=server.serve_forever, args=(.02,))
            worker.start()
            try:
                def send(body=b'{"op":"overview"}', *, short=False, twice=False):
                    with closing(HTTPConnection(server.hostport, timeout=3)) as client:
                        client.putrequest("POST", "/api")
                        client.putheader("Authorization", "Bearer "+server.token)
                        client.putheader("Origin", server.origin)
                        for _ in range(2 if twice else 1):
                            client.putheader("Content-Type", "application/json")
                        client.putheader("Content-Length", str(len(body) + int(short)))
                        client.endheaders(body)
                        if short:
                            client.sock.shutdown(socket.SHUT_WR)
                        res = client.getresponse()
                        res.read()
                        return res.status, int(res.getheader("X-Session-Seconds"))

                self.assertEqual(send(short=True)[0], 400)
                self.assertEqual(send(twice=True)[0], 403)
                self.assertEqual(send(b'{"op":"scan","op":"overview"}')[0], 400)
                app.handle.assert_not_called()
                server.deadline = time.monotonic() + 12
                status, remaining = send()
                self.assertEqual(status, 200)
                self.assertTrue(0 < remaining <= 12)
                server.deadline = 0
                self.assertEqual(send(), (401, 0))
                app.handle.assert_called_once_with({"op":"overview"})
            finally:
                server.shutdown()
                worker.join()


class EventTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory(dir=".",prefix=".lab-wire-"))
        self.root = Path(tmp).absolute()
        self.archive = Mock()
        self.archive.load.return_value = {}
        capture(self.root, io.BytesIO(b'{"hook_event_name":"Stop","session_id":"sample"}'))
        self.path, = (self.root/"events").glob("*.json")
        self.event = json.loads(self.path.read_bytes())

    def test_reimport_is_a_noop_and_modified_id_preserves_previous_event(self):
        self.assertEqual(import_events(self.root, self.archive), 1)
        self.assertEqual(import_events(self.root, self.archive), 1)
        self.path.write_text(json.dumps(self.event | {"event":"SessionEnd"}))
        with self.assertRaisesRegex(Denied, "EVENT_CHANGED"):
            import_events(self.root, self.archive)
        self.archive.save.assert_called_once()
        self.assertEqual(self.archive.load.return_value["hooks"], [self.event])

    def test_malformed_event_batch_never_reaches_archive(self):
        capture(self.root, io.BytesIO(b'{"hook_event_name":"Stop","session_id":"other"}'))
        for patch in ({"at":-1}, {"at":True}, {"at":float("inf")}, {"at":10**60},
                      {"agent_id":"a"*32}, {"session":"text"}, {"unexpected":1}, {"event":[]}):
            self.path.write_text(json.dumps(self.event | patch))
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                import_events(self.root, self.archive)
        self.assertEqual(self.archive.load.return_value, {})
        self.archive.save.assert_not_called()
