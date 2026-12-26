"""Use only isolated, temporary homes and project-local synthetic DPAPI archives."""
from contextlib import closing
import io
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from memoryshield.protection.baseline import Archive
from memoryshield.store import Denied
from memoryshield.v4 import __main__ as cli
from memoryshield.v4.runtime import capture, import_events


class ArchiveRegression(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory(dir=".", prefix=".lab-catalog-"))
        self.root = Path(tmp).absolute()
        self.home = self.root/"home"
        cli.demo_files(self.home)
        self.folder = self.root/"archive"
        self.archive = Archive(self.folder, "synthetic")

    def console(self):
        db = self.enterContext(closing(sqlite3.connect(":memory:")))
        return cli.Console(cli.Observer(self.home, self.archive, defer_scan=True), db)

    def test_missing_catalog_is_not_recreated_without_version_backups(self):
        app = self.console()
        app.handle(dict(op="threshold", value=60))
        self.assertFalse(list(self.folder.glob("*.ms3")))
        self.archive.path.rename(self.folder/"detached.bin")
        with self.assertRaisesRegex(Denied, "CATALOG_MISSING"):
            Archive(self.folder, "synthetic").load()
        with self.assertRaisesRegex(Denied, "CATALOG_MISSING"):
            self.archive.load()
        self.assertFalse(self.archive.path.exists())

    def test_new_empty_archive_reopens_even_without_a_scan(self):
        self.assertEqual(self.archive.load(), Archive(self.folder, "synthetic").load())

    def test_key_loss_or_change_prevents_backup_and_locks_updates(self):
        app = self.console()
        original = self.archive.path.read_bytes()
        self.archive.key.rename(self.folder/"detached.key")
        with self.assertRaisesRegex(Denied, "MISSING_KEY"):
            self.archive.backup(b"sample")
        self.archive.key.write_bytes(b"synthetic-change")
        with self.assertRaisesRegex(Denied, "KEY_CHANGED"):
            self.archive.backup(b"sample")
        with self.assertRaisesRegex(Denied, "RESTART_REQUIRED"):
            app.handle(dict(op="threshold", value=60))
        self.assertFalse(list(self.folder.glob("*.ms3")))
        self.assertTrue(app.monitor.failed)
        self.assertEqual(original, self.archive.path.read_bytes())

    def test_broken_ledger_does_not_rewrite_catalog_on_startup(self):
        with cli.archive_at(self.root,self.home,None,False) as archive:
            state = archive.load()
            state["ledger"] = "invalid"
            archive.save(state)
            path = archive.path
        original = path.read_bytes()
        with patch.object(cli.Server, "launch", side_effect=AssertionError("unexpected launch")):
            with self.assertRaisesRegex(Denied, "DAMAGED"):
                cli.serve(self.home, self.root)
        self.assertEqual(original, path.read_bytes())

    def test_hook_queues_are_scoped_and_legacy_queue_is_not_claimed(self):
        one = self.root/"hook-scopes"/cli.archive_scope(self.home,None,False)
        two = self.root/"hook-scopes"/cli.archive_scope(self.root/"other",None,False)
        payload = b'{"hook_event_name":"Stop","session_id":"sample"}'
        for folder in (one, self.root):
            capture(folder, io.BytesIO(payload))
        self.assertEqual(import_events(two, self.archive), 0)
        self.assertEqual(import_events(one, self.archive), 1)
        self.assertEqual(len(self.archive.load()["hooks"]), 1)
