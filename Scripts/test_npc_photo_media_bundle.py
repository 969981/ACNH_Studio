import hashlib,io,json,tempfile,unittest,zipfile
from pathlib import Path
from PIL import Image
from build_npc_photo_media_bundle import BASELINE,UPSTREAM,EXPECTED,ROOT,bundle,rgba,sha

def fixture(root):
    records=[]
    for i,(item,ids) in enumerate(sorted(EXPECTED.items())):
        b=io.BytesIO();Image.new("RGBA",(256,256),(i*25,30,40,255)).save(b,format="PNG");raw=b.getvalue()
        rel=f"pixels/{item}/1_0.png";target=root/rel;target.parent.mkdir(parents=True);target.write_bytes(raw)
        pixel=rgba(raw)
        records.append({"photo_item_id":item,"source_rows":[{"source_index":row,"res_name":res,"label":label} for row,res,label in sorted(ids)],
            "archive":{"path":f"source/{item}","sha256":"a"*64},"textures":[{"path":rel,"width":256,"height":256,"sha256":sha(raw),"rgba_sha256":pixel,"brti_name":f"photo{item}","bntx_sha256":"b"*64,"isolated_probe_sha256":"c"*64}],
            "historical_png":{"sha256":sha(raw),"rgba_sha256":pixel,"pixel_equivalent":True,"original_pixel_matches":[rel]},"errors":[],"native_icon_verified":False,"runtime_verified":False})
    return {"schema":"acnh-npc-photo-item-pixel-proof-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"summary":{"fully_verified_archives":6,"historical_png_verified":6,"historical_pixel_equivalent":6,"expected_textures":6,"verified_textures":6},"records":records}
def save(root,m):(root/"manifest.json").write_text(json.dumps(m),encoding="utf-8")

class PhotoBundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.m=fixture(self.root);save(self.root,self.m)
    def tearDown(self):self.tmp.cleanup()
    def test_deterministic_zip_and_identity(self):
        a,m=bundle(self.root);b,_=bundle(self.root)
        self.assertEqual(a,b);self.assertEqual(len(m["photos"]),6);self.assertEqual(len(m["records"]),7)
        by_label={r["label"]:r for r in m["records"]}
        self.assertEqual(by_label["otg"]["path"],by_label["otgB"]["path"])
        self.assertNotEqual(by_label["tkkA"]["path"],by_label["tkkB"]["path"])
        self.assertFalse(m["native_icon_verified"])
        with zipfile.ZipFile(io.BytesIO(a)) as z:
            self.assertEqual(len(z.namelist()),7)
            self.assertIsNone(z.testzip())
            self.assertEqual(json.loads(z.read(ROOT+"/manifest.json")),m)
    def test_incomplete_proof_rejected(self):
        self.m["summary"]["historical_pixel_equivalent"]=5;save(self.root,self.m)
        with self.assertRaises(ValueError):bundle(self.root)
    def test_changed_bytes_rejected(self):
        p=self.root/self.m["records"][0]["textures"][0]["path"];p.write_bytes(p.read_bytes()+b"changed")
        with self.assertRaises(ValueError):bundle(self.root)
    def test_label_confusion_rejected(self):
        r=next(r for r in self.m["records"] if r["photo_item_id"]==378);r["source_rows"][0]["label"]="tkkB";save(self.root,self.m)
        with self.assertRaises(ValueError):bundle(self.root)
    def test_path_escape_rejected(self):
        r=self.m["records"][0];r["textures"][0]["path"]="../escape.png";r["historical_png"]["original_pixel_matches"]=["../escape.png"];save(self.root,self.m)
        with self.assertRaises(ValueError):bundle(self.root)
    def test_false_native_claim_rejected(self):
        self.m["records"][0]["native_icon_verified"]=True;save(self.root,self.m)
        with self.assertRaises(ValueError):bundle(self.root)

if __name__=="__main__":unittest.main()
