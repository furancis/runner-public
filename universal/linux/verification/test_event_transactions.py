"""Public EventService transactions against a separately held SQLite writer.

These private fixtures qualify the maintained Events seam. They do not enable
production Events, invoke a provider, or claim native vault/network acceptance.
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[3]
UNIVERSAL = Path(os.environ.get("RUNNER_UNIVERSAL_SOURCE", ROOT / "universal"))
sys.path.insert(0, str(UNIVERSAL))
from universal_runner.events import AuthorisationError, EventService


class FixtureVault:
    def __init__(self):
        self.values = {}

    def put(self, value):
        reference = "fixture-key-" + secrets.token_hex(16)
        self.values[reference] = value
        return reference

    def get(self, reference):
        return self.values[reference]

    def delete(self, reference):
        del self.values[reference]


class VerificationTransport:
    def post(self, url, body, headers):
        return 200, json.dumps({"challenge": json.loads(body)["challenge"]}).encode()


class CurrentEventTransactions(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="runner-event-transaction-")
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "events.sqlite"
        self.current = threading.Event()
        self.current.set()
        self.service = EventService(
            self.path, FixtureVault(),
            lambda principal, name, arguments, action: self.current.is_set(),
            VerificationTransport(),
        )
        self.addCleanup(self.service.close)
        self.schema = {"type": "object"}
        self.service.register_event(
            "fixture.changed", "Private transaction fixture", self.schema, self.schema,
        )
        self.delivery = {
            "mode": "webhook", "url": "https://fixture.example/callback",
            "secret": "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode(),
        }
        self.marker = secrets.token_hex(32)

    def rows(self, table):
        with sqlite3.connect(self.path) as reader:
            return reader.execute("SELECT * FROM " + table + " ORDER BY rowid").fetchall()

    def durable_state(self):
        return {
            table: self.rows(table)
            for table in (
                "mcp_event_source", "mcp_event_subscriptions",
                "mcp_event_outbox", "mcp_event_receipts",
            )
        }

    def subscribe(self):
        return self.service.subscribe(
            "subscriber", "fixture.changed", {}, self.delivery,
        )["id"]

    def publish(self, event_id):
        return self.service.publish(
            "host", "fixture.changed", {"marker": self.marker}, "task-fixture",
            event_id=event_id,
        )

    def revoked_during_writer_wait(self, operation):
        before = self.durable_state()
        began = threading.Event()
        outcome = {}

        def invoke():
            try:
                outcome["value"] = operation()
            except Exception as error:
                outcome["error"] = error

        # The SQLite observer only signals the real BEGIN attempt. The separate
        # connection owns the actual writer exclusion, not a replaced method.
        self.service._db.set_trace_callback(
            lambda sql: began.set() if sql == "BEGIN IMMEDIATE" else None
        )
        blocker = sqlite3.connect(self.path, isolation_level=None)
        blocker.execute("BEGIN IMMEDIATE")
        worker = threading.Thread(target=invoke)
        worker.start()
        try:
            self.assertTrue(began.wait(5), "public method did not reach its writer transaction")
            self.assertTrue(worker.is_alive())
            self.current.clear()
        finally:
            blocker.execute("ROLLBACK")
            blocker.close()
            worker.join(5)
            self.service._db.set_trace_callback(None)
        self.assertFalse(worker.is_alive(), "event transaction did not settle")
        self.assertIsInstance(outcome.get("error"), AuthorisationError, outcome)
        self.assertNotIn("value", outcome)
        self.assertEqual(self.durable_state(), before, "revoked call changed durable state")

    def test_publish_rechecks_after_writer_wait_and_retries_once_when_current(self):
        self.subscribe()
        self.revoked_during_writer_wait(lambda: self.publish("publish-fixture"))
        self.current.set()
        first = self.publish("publish-fixture")
        duplicate = self.publish("publish-fixture")
        self.assertFalse(first["duplicate"])
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(first["sequence"], duplicate["sequence"])
        self.assertEqual(len(self.rows("mcp_event_source")), 1)
        self.assertEqual(len(self.rows("mcp_event_outbox")), 1)
        with sqlite3.connect(self.path) as reader:
            data = reader.execute("SELECT data_json FROM mcp_event_source").fetchone()[0]
        self.assertEqual(json.loads(data), {"marker": self.marker})

    def test_duplicate_publication_rechecks_after_writer_wait(self):
        self.publish("existing-fixture")
        self.revoked_during_writer_wait(lambda: self.publish("existing-fixture"))
        self.current.set()
        self.assertTrue(self.publish("existing-fixture")["duplicate"])
        self.assertEqual(len(self.rows("mcp_event_source")), 1)

    def test_unsubscribe_rolls_back_after_writer_wait_and_retries_when_current(self):
        self.subscribe()
        self.publish("unsubscribe-fixture")
        unsubscribe = lambda: self.service.unsubscribe(
            "subscriber", "fixture.changed", {}, self.delivery,
        )
        self.revoked_during_writer_wait(unsubscribe)
        self.current.set()
        self.assertEqual(unsubscribe(), {})
        with sqlite3.connect(self.path) as reader:
            subscription = reader.execute("SELECT state FROM mcp_event_subscriptions").fetchone()[0]
            delivery = reader.execute("SELECT state FROM mcp_event_outbox").fetchone()[0]
        self.assertEqual(subscription, "unsubscribed")
        self.assertEqual(delivery, "cancelled")

    def test_acknowledgement_rolls_back_after_writer_wait_and_retries_once(self):
        subscription = self.subscribe()
        self.publish("ack-fixture")
        acknowledge = lambda: self.service.acknowledge_execution(
            "subscriber", "ack-fixture", subscription, "fixture-receipt",
        )
        self.revoked_during_writer_wait(acknowledge)
        self.current.set()
        self.assertEqual(acknowledge()["consumption_state"], "consumer_reported")
        self.assertEqual(acknowledge()["consumption_state"], "consumer_reported")
        self.assertEqual(len(self.rows("mcp_event_receipts")), 1)

    def test_publication_rechecks_after_filter_callback_before_commit(self):
        def revoke_during_filter(arguments, data):
            self.current.clear()
            return True

        self.service.register_event(
            "fixture.filtered", "Private filter fixture", self.schema, self.schema,
            matcher=revoke_during_filter, matcher_revision="fixture-filter-v1",
        )
        self.service.subscribe("subscriber", "fixture.filtered", {}, self.delivery)
        before = self.durable_state()
        with self.assertRaises(AuthorisationError):
            self.service.publish(
                "host", "fixture.filtered", {"marker": self.marker}, "task-fixture",
                event_id="filter-fixture",
            )
        self.assertEqual(self.durable_state(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
