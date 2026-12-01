import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import audit_resource_integration as audit

class AuditTest(unittest.TestCase):
    def test_collision_and_manifest_gate(self):
        previous = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                def git(*args):
                    return subprocess.check_output(["git", *args]).decode().strip()
                git("init", "-q")
                git("config", "user.email", "test@example.invalid")
                git("config", "user.name", "Audit fixture")
                Path("assets").mkdir()
                Path("assets/a").write_bytes(b"same")
                Path("assets/b").write_bytes(b"same")
                git("add", ".")
                git("commit", "-qm", "base")
                base = git("rev-parse", "HEAD")
                oid = git("rev-parse", "HEAD:assets/a")
                git("update-ref", "refs/remotes/origin/main", base)
                Path("resource-manifests").mkdir()
                Path("resource-manifests/test.json").write_text(json.dumps({
                    "complete": True, "files": {"assets/a": {"git_blob": oid}}
                }))
                git("add", ".")
                git("commit", "-qm", "manifest")
                good = git("rev-parse", "HEAD")
                git("update-ref", "refs/remotes/origin/resource/test", good)
                with patch.object(audit, "BRANCHES", ("test",)), patch.object(
                    audit, "MANIFESTS", {"test": ("resource-manifests/test.json", 1)}
                ), patch("sys.argv", ["audit", "--output", "report.json", "--strict"]), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(audit.main(), 0)
                    report = json.loads(Path("report.json").read_text())
                    self.assertTrue(report["merge_gate"])
                    self.assertEqual(len(report["duplicate_content_groups"]), 1)
                    self.assertEqual(report["duplicate_content_groups"][0]["sha256"],
                                     audit.hashlib.sha256(b"same").hexdigest())
                    Path("assets/a").write_bytes(b"different")
                    git("add", "assets/a")
                    git("commit", "-qm", "conflict")
                    git("update-ref", "refs/remotes/origin/resource/test", "HEAD")
                    self.assertEqual(audit.main(), 1)
                    report = json.loads(Path("report.json").read_text())
                    self.assertIn("assets/a", report["path_conflicts"])
                    self.assertFalse(report["manifests"]["test"]["complete"])
            finally:
                os.chdir(previous)

if __name__ == "__main__":
    unittest.main()
