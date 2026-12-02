#!/usr/bin/env python3
"""Compose NPC special garment geometry from native form and proven item textures.

Derived models, not native runtime shader or icon equivalence.
"""
import argparse,hashlib,json,subprocess,tempfile,zlib
from pathlib import Path
from collections import Counter,defaultdict
from urllib.parse import urlsplit,unquote
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,MAX_SIZE
from audit_npc_outfit_shared_models import checked,rgba,glb_parts,image_bytes,texture_slots
from pack_npc_outfit_glb import encode_glb
from acnh303_media_l3 import validate_glb
from build_static_preview_evidence import BASELINE,require
from audit_npc_outfit_model_inventory import UPSTREAM
def sha(b):return hashlib.sha256(b).hexdigest()

def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","forms","proof","media","wmdlt","packed","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();root=a.media.resolve();dst=a.output.resolve();dst.mkdir(parents=True,exist_ok=True)
    require(not dst.is_relative_to(root) and not dst.is_relative_to(a.upstream.resolve()) and not dst.is_relative_to(a.packed.resolve()),"separate output")
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream")
    forms=json.loads(a.forms.read_text("utf-8"));proof=json.loads(a.proof.read_text("utf-8"));packed=json.loads((a.packed/"manifest.json").read_text("utf-8"))
    require(all(r["source_sha256"]==BASELINE and r["upstream_commit"]==UPSTREAM for r in (forms,proof,packed)),"identity")
    require(proof["summary"]["verified_textures"]==550 and packed["summary"]["packed_models"]==128,"input evidence")
    gaps=[r for r in forms["records"] if r["missing_geometry"]];require(len(gaps)==37,"gap scope")
    by_item={r["item_id"]:r for r in proof["records"]};counts=Counter();rows=[];errors=[];cache={}
    for r in gaps:
        item=r["item"]["item_id"];counts["input_items"]+=1
        try:
            form,=r["matches"]["name_crc32"];name=form["hash_13AB5198"]
            require(zlib.crc32(name.encode())&0xffffffff==int(r["native_form_value"],16),"form CRC")
            candidates=[(c,l) for c in r["archive_candidates"] for l in c["leaves"] if c["match_mode"]=="name_crc32" and c["form_name"]==name and l["fmdl"] and l["fshp"] and l["fvtx"]]
            require(len(candidates)==1,"ambiguous original form geometry")
            c,l=candidates[0];key=(c["git_blob"],l["sha256"])
            if key not in cache:
                raw=git("show",UPSTREAM+":"+c["path"]);require(len(raw)<=MAX_SIZE,"source cap")
                require(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==c["git_blob"],"blob identity")
                leaves=[data for label,data in nested_files(raw,c["path"],af) if label==l["member"] and sha(data)==l["sha256"]]
                require(len(leaves)==1,"BFRES provenance")
                with tempfile.TemporaryDirectory() as td:
                    t=Path(td);inp=t/"form.bfres";inp.write_bytes(leaves[0])
                    proc=subprocess.run([str(a.wmdlt.resolve()),"DECODE",str(inp),"--dest",str(t/"form.glb")],capture_output=True,text=True,timeout=180)
                    outputs=sorted(t.rglob("*.glb"));require(proc.returncode==0 and len(outputs)==1,"form converter failed: "+proc.stderr[-400:])
                    validate_glb(outputs[0]);cache[key]=outputs[0].read_bytes()
            original=cache[key];doc,oldbin=glb_parts(original);buf=bytearray(oldbin)
            require(len(doc.get("buffers",[]))==1 and not doc["buffers"][0].get("uri"),"external geometry buffer")
            before={k:json.dumps(doc.get(k),sort_keys=True) for k in ("meshes","accessors","materials","textures","nodes","scenes","skins","animations")}
            oldviews=json.dumps(doc.get("bufferViews",[]),sort_keys=True);original_count=len(doc.get("bufferViews",[]))
            index=defaultdict(list)
            for t in by_item[item]["texture_proofs"]:
                if t["verified"]:index[t["name"]].append(t)
            images=[];missing=[]
            for i,im in enumerate(doc.get("images",[])):
                uri=im.get("uri","");u=urlsplit(uri);decoded=unquote(u.path);stem=Path(decoded).stem
                matches=index.get(stem,[]) if uri and not(u.scheme or u.netloc or u.query or u.fragment or "/" in decoded or "\\" in decoded) and Path(decoded).suffix.lower()==".png" else []
                if not matches or len({v["rgba_sha256"] for v in matches})!=1:
                    missing.append({"index":i,"uri":uri});continue
                t=matches[0];png=t["full_decode_matches"][0];payload=checked(root,png);pixels=rgba(payload)
                require(pixels[2]==t["rgba_sha256"],"pixel proof mismatch")
                require(payload.startswith(b"\x89PNG\r\n\x1a\n"),"PNG signature")
                buf.extend(b"\0"*((-len(buf))%4));off=len(buf);buf.extend(payload)
                view=len(doc["bufferViews"]);doc["bufferViews"].append({"buffer":0,"byteOffset":off,"byteLength":len(payload)})
                im.pop("uri");im["bufferView"]=view;im["mimeType"]="image/png"
                images.append({"index":i,"uri":uri,"brti_name":stem,"png_sha256":sha(payload),"rgba_sha256":pixels[2]})
            if missing:
                counts["unresolved_image_refs"]+=len(missing)
                errors.append({"item_id":item,"form":name,"unresolved":missing,"available_brti":sorted(index)})
                continue
            require(images,"no material images")
            doc["buffers"][0]["byteLength"]=len(buf);raw=encode_glb(doc,buf);reopened,rebin=glb_parts(raw)
            require(rebin[:len(oldbin)]==oldbin,"geometry bytes changed")
            require(json.dumps(reopened["bufferViews"][:original_count],sort_keys=True)==oldviews,"original views changed")
            require(all(json.dumps(reopened.get(k),sort_keys=True)==v for k,v in before.items()),"geometry/material graph changed")
            for i,im in enumerate(reopened["images"]):require("uri" not in im and sha(image_bytes(reopened,rebin,im))==images[i]["png_sha256"],"PNG readback")
            slots=[(mi,role,ti) for mi,mat in enumerate(reopened.get("materials",[])) for role,ti in texture_slots(mat)]
            require(slots,"no material slots")
            for mi,role,ti in slots:
                require(0<=ti<len(reopened["textures"]),"texture slot index")
                source=reopened["textures"][ti].get("source");require(isinstance(source,int) and 0<=source<len(images),"slot source")
            path=Path("models")/str(item)/"form-composite.glb";target=dst/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
            meta=validate_glb(target);counts["packed_models"]+=1;counts["packed_images"]+=len(images);counts["verified_slots"]+=len(slots)
            rows.append({"item_id":item,"form_name":name,"form_value":r["native_form_value"],"form_archive":c["path"],"form_git_blob":c["git_blob"],"form_bfres_sha256":l["sha256"],"source_geometry_glb_sha256":sha(original),"packed":{"path":path.as_posix(),"sha256":sha(raw),"metadata":meta},"images":images,"material_slots":len(slots),"geometry_bytes_unchanged":True,"native_material_binding_verified":False,"runtime_verified":False})
        except Exception as e:errors.append({"item_id":item,"error":str(e)})
    counts["unique_form_geometry_decoded"]=len(cache)
    result={"schema":"acnh-npc-outfit-form-composite-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"summary":dict(counts),"records":rows,"errors":errors,"native_material_binding_verified":False,"runtime_verified":False}
    (dst/"manifest.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k not in ("records","errors")},ensure_ascii=True))
    print("FORM_COMPOSITE_ERRORS",json.dumps(errors[:15],ensure_ascii=True))
    require(counts["packed_models"]==37 and not errors,"37 form composite models incomplete")
if __name__=="__main__":main()
