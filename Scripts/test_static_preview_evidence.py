import copy
import unittest
from build_static_preview_evidence import photo_candidate, unique_candidate, STRONG, safe_path

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.im={"source_path":"original/FtrIcon/a.bntx","canonical_png_path":"images/a.png",
                 "native_name":"a_Remake_0_0","png_sha256":"a"*64,"historical_sha256":"a"*64}
        self.slot={"status":STRONG,"expected_names":["a_Remake_0_0"],
                   "historical_fresh_matches":[self.im],"fresh_name_candidates":[self.im]}
    def test_strong(self):
        self.assertEqual(photo_candidate(self.slot)[1],"static_preview")
    def test_conflicting_name(self):
        slot=copy.deepcopy(self.slot)
        slot["fresh_name_candidates"].append(dict(self.im,png_sha256="b"*64))
        self.assertEqual(photo_candidate(slot),(None,"conflicting_png_digest"))
    def test_weak(self):
        self.assertIsNone(photo_candidate(dict(self.slot,status="weak"))[0])
    def test_bad_path(self):
        for path in ("../a.png","/a.png","a/../b.png","a//b.png","C:/a.png","a\\b.png"):
            self.assertFalse(safe_path(path),path)
    def test_exact_name(self):
        row={"status":"single_source","item":{"internal_name":self.im["native_name"],"ResName":None},"images":[self.im]}
        self.assertEqual(unique_candidate(row)[1],"unique_name_candidate")
        self.assertIsNone(unique_candidate(dict(row,images=[self.im,self.im]))[0])
        self.assertIsNone(unique_candidate(dict(row,item={"internal_name":"other","ResName":None}))[0])

if __name__=="__main__":
    unittest.main()
