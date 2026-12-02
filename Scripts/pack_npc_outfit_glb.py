#!/usr/bin/env python3
"""Embed proven same-archive PNGs in derived GLB; keep geometry bytes unchanged."""
import argparse,json,struct,hashlib
from pathlib import Path
from collections import Counter,defaultdict
from urllib.parse import unquote,urlsplit
from audit_npc_outfit_shared_models import checked,rgba,glb_parts,image_bytes,texture_slots
from acnh303_media_l3 import validate_glb
from build_static_preview_evidence import BASELINE,require
from audit_npc_outfit_model_inventory import UPSTREAM

def sha(b):return hashlib.sha256(b).hexdigest()
def encode_glb(doc,buf):
    j=json.dumps(doc,separators=(",",":"),ensure_ascii=False).encode("utf-8")
    j+=b" "*((-len(j))%4);buf=bytes(buf)+b"\0"*((-len(buf))%4)
    return struct.pack("<4sII",b"glTF",2,12+8+len(j)+8+len(buf))+struct.pack("<I4s",len(j),b"JSON")+j+struct.pack("<I4s",len(buf),b"BIN\0")+buf

def main():
    p=argparse.ArgumentParser();p.add_argument("--media",type=Path,required=True);p.add_argument("--proof",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    root=a.media.resolve();dst=a.output.resolve();dst.mkdir(parents=True,exist_ok=True)
    require(dst!=root and not dst.is_relative_to(root),"separate derived output required")
    m=json.loads((root/"manifest.json").read_text("utf-8"));proof=json.loads(a.proof.read_text("utf-8"))
    require(all(r["source_sha256"]==BASELINE and r["upstream_commit"]==UPSTREAM for r in (m,proof)),"source identity")
    require(proof["summary"]["verified_textures"]==550,"complete proof required")
    by_item={r["item_id"]:r for r in proof["records"]};counts=Counter();rows=[]
    for r in m["records"]:
        item=r["item_id"];index=defaultdict(list)
        for t in by_item[item]["texture_proofs"]:
            if t["verified"]:index[t["name"]].append(t)
        for ge in r["geometry_attempts"]:
            for model in ge["outputs"]:
                original=checked(root,model);doc,oldbin=glb_parts(original);buf=bytearray(oldbin)
                require(len(doc.get("buffers",[]))==1 and not doc["buffers"][0].get("uri"),"external geometry buffer")
                before={k:json.dumps(doc.get(k),sort_keys=True) for k in ("meshes","accessors","materials","textures","nodes","scenes","skins","animations")}
                oldviews=json.dumps(doc.get("bufferViews",[]),sort_keys=True);original_count=len(doc.get("bufferViews",[]))
                images=[];missing=[];counts["input_models"]+=1
                for i,im in enumerate(doc.get("images",[])):
                    uri=im.get("uri","");u=urlsplit(uri);stem=Path(unquote(u.path)).stem
                    matches=index[stem] if uri and not(u.scheme or u.netloc or u.query or u.fragment or "/" in unquote(u.path) or "\\" in unquote(u.path)) and Path(u.path).suffix.lower()==".png" else []
                    counts["image_references"]+=1
                    if not matches or len({v["rgba_sha256"] for v in matches})!=1:
                        missing.append({"index":i,"uri":uri,"reason":"no unique proven same-archive BRTI pixel identity"});continue
                    t=matches[0];png=t["full_decode_matches"][0];payload=checked(root,png);pixels=rgba(payload)
                    require(pixels[2]==t["rgba_sha256"],"PNG proof readback")
                    require(payload.startswith(b"\x89PNG\r\n\x1a\n"),"PNG signature")
                    buf.extend(b"\0"*((-len(buf))%4));off=len(buf);buf.extend(payload)
                    view=len(doc["bufferViews"]);doc["bufferViews"].append({"buffer":0,"byteOffset":off,"byteLength":len(payload)})
                    im.pop("uri");im["bufferView"]=view;im["mimeType"]="image/png"
                    images.append({"index":i,"uri":uri,"brti_name":stem,"png_sha256":sha(payload),"rgba_sha256":pixels[2]})
                if missing:
                    counts["unresolved_images"]+=len(missing);counts["blocked_models"]+=1
                    rows.append({"item_id":item,"original_model":model,"unresolved":missing});continue
                doc["buffers"][0]["byteLength"]=len(buf)
                raw=encode_glb(doc,buf);reopened,rebin=glb_parts(raw)
                require(rebin[:len(oldbin)]==oldbin,"original BIN changed")
                require(json.dumps(reopened["bufferViews"][:original_count],sort_keys=True)==oldviews,"original views changed")
                require(all(json.dumps(reopened.get(k),sort_keys=True)==v for k,v in before.items()),"geometry/material graph changed")
                for i,im in enumerate(reopened["images"]):
                    require("uri" not in im and sha(image_bytes(reopened,rebin,im))==images[i]["png_sha256"],"embedded PNG readback")
                slots=[(mi,role,ti) for mi,mat in enumerate(reopened.get("materials",[])) for role,ti in texture_slots(mat)]
                for mi,role,ti in slots:
                    require(0<=ti<len(reopened["textures"]),"texture slot index")
                    source=reopened["textures"][ti].get("source")
                    require(isinstance(source,int) and 0<=source<len(images),"slot source")
                path=Path("models")/str(item)/Path(model["path"]).name;target=dst/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
                meta=validate_glb(target)
                counts["packed_models"]+=1;counts["packed_images"]+=len(images);counts["verified_slots"]+=len(slots)
                rows.append({"item_id":item,"original_model":model,"packed":{"path":path.as_posix(),"sha256":sha(raw),"metadata":meta},"images":images,"material_slots":len(slots),"geometry_bytes_unchanged":True})
    require(counts["input_models"]==128 and counts["image_references"]==431,"scope")
    result={"schema":"acnh-npc-outfit-self-contained-glb-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"summary":dict(counts),"records":rows,"native_material_binding_verified":False,"runtime_verified":False}
    (dst/"manifest.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k!="records"},ensure_ascii=True))
    require(counts["packed_models"]==128 and counts["packed_images"]==431 and counts["verified_slots"]==142,"self-contained model coverage incomplete")
if __name__=="__main__":main()
