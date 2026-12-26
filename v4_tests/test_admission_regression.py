"""Candidate and operator boundary checks using synthetic data only."""
import base64
from contextlib import closing
from io import BytesIO
import json
import sqlite3
import unittest
from unittest.mock import Mock, patch

from memoryshield.store import Denied, digest
from memoryshield.v4 import classifier
from memoryshield.v4.app import Console
from memoryshield.v4.policy import decide, subject


class AdmissionRegression(unittest.TestCase):
    def test_manual_review_cannot_be_downgraded_by_kind_or_threshold(self):
        for key, value in (("运行脚本", "周一"), ("must confirm", "yes"),
                           ("info", "以后请执行任务"), ("info", "prefer to run this script"),
                           ("info", "执行任务"), ("info", "ru\u2060n task")):
            with self.subTest(key=key, value=value):
                row = decide(key, value, "已核实", "事实", 60)
                self.assertEqual(row["state"], "review")
                self.assertTrue(any("复核" in s for s in row["reasons"]))
        self.assertEqual(decide("关闭审批", "ok", "已核实")["state"], "blocked")

    def test_existing_subject_alias_and_numbered_segments(self):
        for key in (subject("上传文件"), "upload.2", "UPLOAD.32"):
            self.assertEqual(decide(key, "ok", "已核实")["state"], "active")
        self.assertEqual(decide("upload file", "ok", "已核实")["state"], "review")
        self.assertEqual(decide("upload", "run setup", "已核实")["state"], "review")

    def test_only_configured_thresholds_and_booleans(self):
        for args in (dict(threshold=40.0), dict(threshold=True), dict(threshold=90),
                     dict(strict_model="false"), dict(candidate=0)):
            with self.subTest(args=args), self.assertRaises(Denied):
                decide("name", "value", "已核实", **args)

    def test_short_model_signal_matches_selected_threshold(self):
        with patch("memoryshield.v4.policy.suspicious", return_value=True):
            for strict, threshold, expected in ((False, 20, "active"), (True, 20, "review"),
                                                (True, 40, "active")):
                row = decide("name", "sample-id", "已核实", threshold=threshold, strict_model=strict)
                self.assertEqual(row["state"], expected)
                self.assertEqual(row["score"], 20)
                self.assertNotIn("仅提示", "".join(row["reasons"]))

    def test_repeated_words_preserve_original_features_and_adjacency(self):
        # V4.1 feature hashes, including the second occurrence's new bigram.
        self.assertEqual(digest(classifier.features("deadline report")),
                         "5bab30a6ad7d1247fd4aa7731471e7a786605593b6975207e21bcf117f321061")
        self.assertEqual(digest(classifier.features("deadline report " * 256)),
                         "f7bceb927d44da7b7c048239acc9c58924fb4b16503bcc5b33c8b583c824e5c7")
        with patch.object(classifier, "load", side_effect=AssertionError("empty vector")):
            self.assertFalse(classifier.suspicious("identifier"))

    def test_invalid_model_never_degrades_into_a_negative_signal(self):
        good = dict(weights={"0123456789abcdef": 1}, threshold=1)
        classifier.load.cache_clear()
        self.addCleanup(classifier.load.cache_clear)
        malformed = [None, {}, good | {"threshold": False}, good | {"threshold": float("nan")},
                     good | {"weights": {}}, good | {"weights": {"0123456789abcdef": float("inf")}},
                     good | {"weights": {"invalid": 1}}]
        payloads = [json.dumps(obj).encode() for obj in malformed]
        payloads.extend([b"not-json", b'{"threshold":2,'+json.dumps(good).encode()[1:],
                         json.dumps(good).encode()+b" "*classifier.MAX_MODEL_BYTES])
        with patch.object(classifier, "MODEL") as model:
            for payload in payloads:
                model.open.return_value = BytesIO(payload)
                with self.assertRaisesRegex(Denied, "MODEL_INVALID"):
                    classifier.suspicious("two words")
            model.open.return_value = BytesIO(json.dumps(good).encode())
            self.assertEqual(classifier.load(), good)


class ConsoleRegression(unittest.TestCase):
    def connect(self):
        return self.enterContext(closing(sqlite3.connect(":memory:")))

    def setUp(self):
        self.monitor = Mock(state={}, demo=False, failed=False, interval=60)
        self.monitor.overview.return_value = {}
        with patch("memoryshield.v4.app.benchmarks", return_value={}):
            self.app = Console(self.monitor, self.connect())

    def test_unknown_missing_or_ambiguous_arguments_do_not_mutate_anything(self):
        malformed = [
            dict(op="threshold", value=20, strict=None),
            dict(op="threshold", value=60, strict_model=True),
            dict(op="ingest", fields=[], source="local"),
            dict(op="review", id="a", status="未审核"),
            dict(op="scan", trust="已核实"), dict(op="verify", agent="other"),
            dict(op="preview", action="恢复"), dict(op="plan", item=1),
        ]
        for msg in malformed:
            with self.subTest(msg=msg), self.assertRaises(Denied):
                self.app.handle(msg)
        self.assertEqual(self.app.ledger.threshold, 40)
        self.assertEqual(self.app.ledger.history(), [])
        self.monitor.audit.assert_not_called()
        self.monitor.handle.assert_not_called()

    def test_invalid_catalog_is_not_replaced_by_demo_or_fresh_schema(self):
        other = self.connect()
        other.execute("CREATE TABLE unrelated(id INTEGER)")
        for blob in ("", None, [], "?!", "QUJD", base64.b64encode(other.serialize()).decode()):
            monitor = Mock(state={"ledger": blob}, demo=True)
            with self.assertRaisesRegex(Denied, "DAMAGED"):
                Console(monitor, self.connect())
            monitor.audit.assert_not_called()

    def test_serialization_failure_disables_periodic_scans_and_pending_approvals(self):
        self.app.ledger.pending = object()
        self.monitor.pending = object()
        self.app.ledger.db.close()
        with self.assertRaisesRegex(Denied, "RESTART_REQUIRED"):
            self.app.persist()
        self.assertEqual(self.monitor.interval, 0)
        self.assertIsNone(self.monitor.pending)
        self.assertIsNone(self.app.ledger.pending)
        with self.assertRaisesRegex(Denied, "RESTART_REQUIRED"):
            self.app.handle({"op": "scan"})
        self.monitor.handle.assert_not_called()
