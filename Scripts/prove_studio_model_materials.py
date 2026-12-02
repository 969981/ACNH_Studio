#!/usr/bin/env python3
"""Prove item-archive BRTI pixels, then embed exact name-matched textures.

Input is the geometry pilot manifest. Never substitute a texture from another
archive, infer by dimensions alone, or claim native shader equivalence.
"""
import argparse,hashlib,json,subprocess,tempfile
from pathlib import Path
from collections import Counter,defaultdict
from urllib.parse import urlsplit,unquote
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,valid_bntx_slices,parse_bntx,MAX_SIZE
from audit_npc_outfit_isolated_brti import isolate
from acnh303_babybed_texture_export import convert
from audit_npc_outfit_shared_models import checked,rgba,glb_parts,image_bytes,texture_slots
from pack_npc_outfit_glb import encode_glb
from acnh303_media_l3 import validate_glb
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require

def sha(b):return hashlib.sha256(b).hexdigest()

def prove_group(bn,expected,wimgt):
    require(parse_bntx(bn)==expected,"native BRTI identity")
    with tempfile.TemporaryDirectory() as td:
        full=defaultdict(list)
        for path,_,_ in convert(wimgt,bn,Path(td),180):
            data=path.read_bytes();full[rgba(data)].append(data)
    require(sum(map(len,full.values()))==len(expected),"full decoder count")
    observed=Counter();out=[]
    for t in expected:
        probe=isolate(bn,t["index"]);native=parse_bntx(probe)
        require(len(native)==1 and {k:v for k,v in native[0].items() if k!="index"}=={k:v for k,v in t.items() if k!="index"},"isolated name pointer identity")
        with tempfile.TemporaryDirectory() as td:
            result=convert(wimgt,probe,Path(td),180)
            require(len(result)==1,"isolated decoder count")
            data=result[0][0].read_bytes();pixels=rgba(data)
        require(pixels[:2]==(t["width"],t["height"]) and pixels in full,"isolated pixel identity")
        observed[pixels]+=1
        out.append((t,full[pixels][0],pixels[2],sha(probe)))
    require(observed==Counter({k:len(v) for k,v in full.items()}),"complete pixel multiset")
    return out

def pack_model(original,index):
    doc,oldbin=glb_parts(original);buf=bytearray(oldbin)
    require(len(doc.get("buffers",[]))==1 and not doc["buffers"][0].get("uri"),"external geometry buffer")
    before={k:json.dumps(doc.get(k),sort_keys=True) for k in ("meshes","accessors","materials","textures","nodes","scenes","skins","animations")}
    original_views=json.dumps(doc.get("bufferViews",[]),sort_keys=True);view_count=len(doc.get("bufferViews",[]))
    images=[];missing=[]
    for i,im in enumerate(doc.get("images",[])):
        uri=im.get("uri","")
        if not uri and "bufferView" in im:
            # Existing bytes are not silently promoted to proven native textures.
            missing.append({"index":i,"reason":"existing embedded image lacks independent native name proof"});continue
        u=urlsplit(uri);decoded=unquote(u.path)
        safe=bool(uri) and not(u.scheme or u.netloc or u.query or u.fragment or "/" in decoded or "\\" in decoded or ":" in decoded)
        name=Path(decoded).stem
        matches=index.get(name,[]) if safe and Path(decoded).suffix.lower()==".png" else []
        if not matches or len({p["rgba_sha256"] for p,data in matches})!=1:
            missing.append({"index":i,"uri":uri,"reason":"no unique proven same-archive BRTI"});continue
        proof,payload=matches[0]
        require(sha(payload)==proof["png_sha256"] and rgba(payload)[2]==proof["rgba_sha256"],"texture readback")
        buf.extend(b"\0"*((-len(buf))%4));offset=len(buf);buf.extend(payload)
        view=len(doc["bufferViews"]);doc["bufferViews"].append({"buffer":0,"byteOffset":offset,"byteLength":len(payload)})
        im.pop("uri");im["bufferView"]=view;im["mimeType"]="image/png"
        images.append({"index":i,"uri":uri,**proof})
    if missing:return None,images,missing,0
    doc["buffers"][0]["byteLength"]=len(buf);raw=encode_glb(doc,buf);reopened,rebin=glb_parts(raw)
    require(rebin[:len(oldbin)]==oldbin,"geometry changed")
    require(json.dumps(reopened.get("bufferViews",[])[:view_count],sort_keys=True)==original_views,"original buffer views changed")
    require(all(json.dumps(reopened.get(k),sort_keys=True)==v for k,v in before.items()),"original model graph changed")
    for i,im in enumerate(reopened.get("images",[])):
        require("uri" not in im and sha(image_bytes(reopened,rebin,im))==images[i]["png_sha256"],"embedded PNG readback")
    slots=[(mi,role,ti) for mi,mat in enumerate(reopened.get("materials",[])) for role,ti in texture_slots(mat)]
    for mi,role,ti in slots:
        require(0<=ti<len(reopened["textures"]),"texture slot")
        source=reopened["textures"][ti].get("source")
        require(isinstance(source,int) and 0<=source<len(images),"texture image source")
    return raw,images,missing,len(slots)

def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","pilot","wimgt","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();root=a.pilot.resolve();dst=a.output.resolve()
    require(dst!=root and not dst.is_relative_to(root) and not dst.is_relative_to(a.upstream.resolve()),"separate output")
    dst.mkdir(parents=True,exist_ok=True)
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    m=json.loads((root/"manifest.json").read_text("utf-8"))
    require(m["schema"]=="acnh-studio-model-geometry-pilot-v1" and m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM,"pilot identity")
    counts=Counter();rows=[];cache={};total=0
    for r in m["records"]:
        if not r["geometry"]:continue
        item=r["item"]["item_id"];src=r["archive"];key=(src["git_blob"],src["path"])
        if key not in cache:
            data=git("show",UPSTREAM+":"+src["path"])
            require(len(data)<=MAX_SIZE and sha(data)==r["archive_sha256"],"original archive identity")
            require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==src["git_blob"],"git blob")
            expected={(x["member"],x["offset"]):x for x in r["bntx"]};seen=set();index=defaultdict(list);errors=[]
            for label,leaf in nested_files(data,src["path"],af):
                for offset,bn in ([(0,leaf)] if af.detect(leaf)=="bntx" else valid_bntx_slices(leaf)):
                    k=(label,offset)
                    if k not in expected:
                        errors.append({"member":label,"offset":offset,"error":"pilot did not verify BNTX"});continue
                    e=expected[k];seen.add(k)
                    require(sha(bn)==e["sha256"],"BNTX digest")
                    counts["expected_textures"]+=len(e["textures"])
                    try:
                        proofs=prove_group(bn,e["textures"],a.wimgt.resolve())
                        for t,payload,pixels,probe_sha in proofs:
                            proof={"brti_name":t["name"],"brti_index":t["index"],"member":label,"offset":offset,"bntx_sha256":sha(bn),"probe_sha256":probe_sha,"png_sha256":sha(payload),"rgba_sha256":pixels}
                            index[t["name"]].append((proof,payload))
                        counts["proven_textures"]+=len(proofs);counts["proven_groups"]+=1
                    except Exception as exc:errors.append({"member":label,"offset":offset,"error":str(exc)});counts["unproven_groups"]+=1
            require(seen==set(expected),"BNTX coverage")
            cache[key]=(index,errors)
        index,errors=cache[key]
        for model in r["geometry"]:
            counts["input_models"]+=1;original=checked(root,model)
            rec={"item_id":item,"scope":r["scope"],"archive":src,"original_model":model,"texture_proof_errors":errors,"native_material_binding_verified":False,"runtime_verified":False}
            try:
                raw,images,missing,slots=pack_model(original,index)
                rec.update(images=images,unresolved=missing,material_slots=slots)
                if raw is None:
                    counts["blocked_models"]+=1;counts["unresolved_images"]+=len(missing)
                else:
                    # A geometry-only GLB is not a textured model.
                    kind="textured" if images and slots else "geometry_only"
                    path=Path("models")/str(item)/(model["sha256"]+".glb")
                    target=dst/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
                    total+=len(raw);require(total<=1024**3,"output cap")
                    meta=validate_glb(target);require(sha(target.read_bytes())==sha(raw),"model readback")
                    rec.update(packed={"path":path.as_posix(),"sha256":sha(raw),"metadata":meta},geometry_bytes_unchanged=True,kind=kind)
                    counts["packed_models"]+=1;counts[kind+"_models"]+=1;counts["packed_images"]+=len(images);counts["verified_slots"]+=slots
            except Exception as exc:rec["error"]=str(exc);counts["packing_errors"]+=1
            rows.append(rec)
    require(counts["input_models"]==counts["packed_models"]+counts["blocked_models"]+counts["packing_errors"],"model partition")
    result={"schema":"acnh-studio-model-material-proof-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"summary":dict(counts),"unique_archives":len(cache),"records":rows,"native_material_binding_verified":False,"runtime_verified":False}
    (dst/"manifest.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_MODEL_MATERIAL_PROOF",json.dumps({k:v for k,v in result.items() if k!="records"},ensure_ascii=True))
    print("STUDIO_MODEL_MATERIAL_BLOCKERS",json.dumps([{"item_id":r["item_id"],"unresolved":r.get("unresolved",[]),"error":r.get("error"),"texture_proof_errors":r["texture_proof_errors"]} for r in rows if r.get("unresolved") or r.get("error") or r["texture_proof_errors"]][:20],ensure_ascii=True))
if __name__=="__main__":main()
