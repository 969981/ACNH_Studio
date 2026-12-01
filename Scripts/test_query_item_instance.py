#!/usr/bin/env python3
"""Regression tests for read-only instance inspection."""
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from query_item_instance import inspect_record, query


def record(item_id, word, flag2=165, flag3=90):
    return (item_id.to_bytes(2, "little") + bytes((flag2, flag3)) +
            word.to_bytes(4, "little")).hex()


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "fixture.db"
        self.manifest = Path(self.tmp.name) / "manifest.json"
        with sqlite3.connect(self.db) as db:
            db.executescript("""
                CREATE TABLE item_instance_profile(item_id INTEGER PRIMARY KEY,
                    quantity_model TEXT,stack_limit INTEGER,counter_eligible INTEGER,
                    effective_limit INTEGER,remake_count_b INTEGER,remake_ability INTEGER,
                    native_parameter_type TEXT);
                INSERT INTO item_instance_profile VALUES
                    (1,'ordinary_count_low_byte_conditional',10,0,NULL,NULL,NULL,NULL),
                    (2,'opaque',NULL,1,100,NULL,NULL,'Tool'),
                    (3,'opaque',NULL,0,NULL,3,2,'Ftr'),
                    (4,'opaque',10,0,NULL,3,2,'Unknown'),
                    (65534,'opaque',NULL,0,NULL,NULL,NULL,NULL);
                CREATE TABLE field_flower_instance_profile(plant_id INTEGER PRIMARY KEY);
                INSERT INTO field_flower_instance_profile VALUES(60279);
            """)
        db.close()
        self.manifest.write_text(json.dumps({"item_instance_scope_gate": True,
            "sqlite_sha256": hashlib.sha256(self.db.read_bytes()).hexdigest()}))

    def inspect(self, item_id, word, context="inventory"):
        return inspect_record(self.db, self.manifest, record(item_id, word), context)

    def test_quantity(self):
        self.assertEqual(self.inspect(1, 0xfc00aa09)["fields"]["quantity"],
                         {"value": 10, "limit": 10, "valid": True})
        self.assertEqual(self.inspect(1, 10)["fields"]["quantity"],
                         {"value": None, "limit": 10, "valid": False})
        self.assertEqual(self.inspect(4, 0)["fields"], {})

    def test_counter_and_remake(self):
        r = self.inspect(2, 0x80050000)
        self.assertEqual(r["fields"]["counter"], {"value": 5, "effective_limit": 100, "remaining": 95})
        self.assertEqual(r["record"]["hex"], record(2, 0x80050000))
        self.assertEqual(r["record"]["flag2"], 165)
        self.assertFalse(r["write_allowed"])
        self.assertFalse(r["runtime_verified"])
        self.assertEqual(self.inspect(3, 0xe047)["fields"]["remake"],
                         {"body": 7, "mode": 0, "value": 2, "unknown": 7, "ability": 2, "body_count": None, "fabric_count": 3})

    def test_field_and_namespace(self):
        r = self.inspect(60279, 0xfe40003f, "field_flower")
        self.assertEqual(r["fields"]["flower"]["genes"], [2, 2, 2, 0])
        self.assertEqual(r["fields"]["flower"]["slots"], 512)
        self.assertEqual(r["fields"]["flower"]["unknown"], 0xfe000000)
        self.assertEqual(self.inspect(60279, 0)["fields"], {})
        self.assertEqual(self.inspect(2, 0, "field_flower")["fields"], {})
        self.assertEqual(self.inspect(65534, 0)["fields"], {})
        self.assertIsNone(query(self.db, self.manifest, 999)["profile"])

    def test_malformed_and_manifest(self):
        for raw in ("00", "gg"*8, "00 "*8, "00"*9):
            with self.assertRaises(ValueError):
                inspect_record(self.db, self.manifest, raw, "inventory")
        with self.assertRaises(ValueError):
            self.inspect(1, 0, "unknown")
        self.manifest.write_text(json.dumps({"item_instance_scope_gate": True, "sqlite_sha256": "0"*64}))
        with self.assertRaises(ValueError):
            self.inspect(1, 0)

    def test_legacy(self):
        self.assertEqual(query(self.db, self.manifest, 2)["profile"]["item_id"], 2)
        self.assertEqual(query(self.db, self.manifest, 60279, field=True)["profile"]["plant_id"], 60279)


class CandidateTests(unittest.TestCase):
    def test_candidate(self):
        path = os.environ.get("ACNH_INSTANCE_DB")
        manifest = os.environ.get("ACNH_INSTANCE_MANIFEST")
        if not path or not manifest:
            if os.environ.get("ACNH_REQUIRE_INSTANCE_CANDIDATE") == "1":
                self.fail("candidate required")
            self.skipTest("real candidate not configured")
        result = inspect_record(path, manifest, record(2100, 5 << 16), "inventory")
        self.assertEqual(result["fields"]["counter"]["remaining"], 95)
        self.assertEqual(inspect_record(path, manifest, record(60279, 0xfe40003f), "field_flower")["fields"]["flower"]["slots"], 512)
        self.assertEqual(inspect_record(path, manifest, record(60279, 0), "inventory")["fields"], {})
        self.assertEqual(inspect_record(path, manifest, record(2100, 0), "field_flower")["fields"], {})
        self.assertFalse(result["write_allowed"])


if __name__ == "__main__":
    unittest.main()
