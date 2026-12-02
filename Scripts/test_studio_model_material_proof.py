import io,unittest,hashlib
from PIL import Image
from prove_studio_model_materials import pack_model
from pack_npc_outfit_glb import encode_glb
from audit_npc_outfit_shared_models import glb_parts,image_bytes,rgba

def fixture(color):
    b=io.BytesIO();Image.new("RGBA",(2,2),color).save(b,format="PNG");raw=b.getvalue()
    return ({"brti_name":"native_Alb","png_sha256":hashlib.sha256(raw).hexdigest(),"rgba_sha256":rgba(raw)[2]},raw)

def model(uri="native_Alb.png"):
    doc={"asset":{"version":"2.0"},"buffers":[{"byteLength":36}],
         "bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36,"target":34962}],
         "accessors":[{"bufferView":0,"componentType":5126,"count":3,"type":"VEC3"}],
         "images":[{"uri":uri}],"textures":[{"source":0}],
         "materials":[{"pbrMetallicRoughness":{"baseColorTexture":{"index":0}}}],
         "meshes":[{"primitives":[{"attributes":{"POSITION":0},"material":0}]}],
         "nodes":[{"mesh":0}],"scenes":[{"nodes":[0]}],"scene":0}
    return encode_glb(doc,bytes(36))

class ProofPackingTests(unittest.TestCase):
    def test_exact_identity_and_original_bytes(self):
        proof,png=fixture((12,34,56,255));src=model()
        raw,images,missing,slots=pack_model(src,{"native_Alb":[(proof,png)]})
        self.assertIsNotNone(raw);self.assertFalse(missing);self.assertEqual(slots,1)
        doc,buf=glb_parts(raw);original,origbin=glb_parts(src)
        self.assertEqual(buf[:len(origbin)],origbin)
        self.assertEqual(doc["meshes"],original["meshes"])
        self.assertEqual(doc["materials"],original["materials"])
        self.assertEqual(image_bytes(doc,buf,doc["images"][0]),png)
        self.assertNotIn("uri",doc["images"][0])
        self.assertEqual(images[0]["brti_name"],"native_Alb")
    def test_missing_and_ambiguous_identity_blocked(self):
        a,b=fixture((1,2,3,255)),fixture((3,2,1,255))
        for index in ({},{"native_Alb":[a,b]},{"other":[a]}):
            raw,_,missing,_=pack_model(model(),index)
            self.assertIsNone(raw);self.assertEqual(len(missing),1)
    def test_path_and_network_rejected(self):
        a=fixture((1,2,3,255))
        for uri in ("../native_Alb.png","https://example.com/native_Alb.png","folder%2Fnative_Alb.png","native_Alb.png?x=1","native_Alb.png#x"):
            raw,_,missing,_=pack_model(model(uri),{"native_Alb":[a]})
            self.assertIsNone(raw);self.assertEqual(len(missing),1)
    def test_same_pixel_duplicate_safe(self):
        a=fixture((1,2,3,255))
        raw,_,missing,_=pack_model(model(),{"native_Alb":[a,a]})
        self.assertIsNotNone(raw);self.assertFalse(missing)

if __name__=="__main__":unittest.main()
