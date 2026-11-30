import hashlib
from pathlib import Path
import tempfile
import unittest
from import_studio_resources import category, verify, PREFIX

class ArchiveTests(unittest.TestCase):
    def test_classification(self):
        self.assertEqual(category(PREFIX+"Bcsv/ItemParam.bcsv"), "bcsv")
        self.assertEqual(category(PREFIX+"Message/String_CNzh.sarc.zs"), "message")
        self.assertEqual(category(PREFIX+"Param/Field/WherearenNpcGardenPreset/foo.byml"), "field_param")
        for family in ("FtrIcon", "ClosetIcon", "GardeningIcon", "NpcIcon", "NpcBromide"):
            self.assertEqual(category(PREFIX+"Model/Layout_"+family+"_x.Nin_NX_NVN.zs"), "image:"+family)
        self.assertIsNone(category(PREFIX+"Model/SomeModel.Nin_NX_NVN.zs"))
        self.assertIsNone(category("elsewhere/Bcsv/ItemParam.bcsv"))
    def test_exact_bytes(self):
        data = b"\x00\xff\x80\r\n"
        sha = hashlib.sha1(b"blob 5\0"+data).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp)/"original.bcsv"
            f.write_bytes(data)
            self.assertEqual(verify(f, sha)["sha256"], hashlib.sha256(data).hexdigest())
            f.write_bytes(data+b"x")
            with self.assertRaises(ValueError):
                verify(f, sha)
if __name__ == "__main__":
    unittest.main()
