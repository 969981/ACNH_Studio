#!/usr/bin/env python3
"""Inspect all unique exact remaining-gap archives and a deterministic furniture pilot.

A valid GLB is geometry conversion evidence only; external texture URIs are
reported, not guessed or promoted to runtime material bindings.
"""
import argparse,hashlib,json,subprocess,tempfile
from collections import Counter,defaultdict
from pathlib import Path
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,valid_bntx_slices,parse_bntx,MAX_SIZE
from audit_npc_outfit_shared_models import glb_parts
from acnh303_media_l3 import validate_glb
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require

def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","index","wmdlt","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();dst=a.output.resolve();dst.mkdir(parents=True,exist_ok=True)
    require(not dst.is_relative_to(a.upstream.resolve()),"derived output only")
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream")
    m=json.loads(a.index.read_text("utf-8"))
    require(m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM and len(m["records"])==11178,"index scope")
    gaps=[r for r in m["records"] if r["remaining_thumbnail_gap"]];require(len(gaps)==222,"gap scope")
    single=[r for r in gaps if r["classification"]=="single_exact_archive"]
    require(len(single)==167 and sum(r["classification"]=="multiple_exact_archives" for r in gaps)==1,"accepted gap partition")
    require(sum(r["item"]["base_kind"]=="Ftr" and r["classification"]=="single_exact_archive" for r in m["records"])==1630,"accepted furniture scope")
    # Select the first 32 distinct exact ordinary furniture archives; gap models are audited separately.
    buckets=defaultdict(list)
    for r in m["records"]:
        if r["item"]["base_kind"]=="Ftr" and not r["remaining_thumbnail_gap"] and r["classification"]=="single_exact_archive":
            buckets[str(r["item"]["base_kind"])].append(r)
    selected=[];used=set()
    while len(selected)<32 and any(buckets.values()):
        for k in sorted(buckets):
            if len(selected)>=32:break
            while buckets[k]:
                r=buckets[k].pop(0);blob=r["archive_candidates"][0]["git_blob"]
                if blob not in used:
                    used.add(blob);selected.append(r);break
    require(len(selected)==32,"furniture pilot scope")
    cache={};counts=Counter();records=[];total=0
    for scope,group in (("remaining_gap",single),("furniture_pilot",selected)):
        for r in group:
            item=r["item"]["item_id"];src=r["archive_candidates"][0];blob=src["git_blob"];path=src["path"]
            counts[scope+"_items"]+=1
            # Cache per blob and source path to keep original member provenance exact.
            key=(blob,path)
            if key not in cache:
                raw=git("show",UPSTREAM+":"+path)
                require(len(raw)<=MAX_SIZE,"archive cap")
                require(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,"original blob hash")
                leaves=[];textures=[];geometry=[];errors=[]
                try:
                    for ordinal,(label,leaf) in enumerate(nested_files(raw,path,af)):
                        fmt=af.detect(leaf);e={"member":label,"format":fmt,"sha256":sha(leaf),"bytes":len(leaf)}
                        if fmt=="bfres":e["header_candidates"]={k.decode():leaf.count(k) for k in (b"FMDL",b"FSHP",b"FVTX",b"FMAT")}
                        leaves.append(e)
                        for off,bn in ([(0,leaf)] if fmt=="bntx" else valid_bntx_slices(leaf)):
                            try:textures.append({"member":label,"offset":off,"sha256":sha(bn),"textures":parse_bntx(bn)})
                            except Exception as exc:errors.append({"stage":"BRTI","member":label,"error":str(exc)})
                        h=e.get("header_candidates",{})
                        if not all(h.get(k,0)>0 for k in ("FMDL","FSHP","FVTX")):continue
                        try:
                            with tempfile.TemporaryDirectory() as td:
                                t=Path(td);inp=t/"input.bfres";inp.write_bytes(leaf)
                                proc=subprocess.run([str(a.wmdlt.resolve()),"DECODE",str(inp),"--dest",str(t/"output.glb")],capture_output=True,text=True,timeout=180)
                                outputs=sorted(t.rglob("*.glb"));require(proc.returncode==0 and outputs,"geometry decoder: "+proc.stderr[-500:])
                                for j,out in enumerate(outputs):
                                    meta=validate_glb(out);payload=out.read_bytes();doc,_=glb_parts(payload)
                                    require(bool(doc.get("meshes")),"empty geometry")
                                    rel=Path("geometry")/blob/f"{ordinal}_{j}.glb";target=dst/rel;target.parent.mkdir(parents=True,exist_ok=True)
                                    if target.exists():require(target.read_bytes()==payload,"geometry collision")
                                    else:target.write_bytes(payload);total+=len(payload)
                                    require(total<=1024**3 and sha(target.read_bytes())==sha(payload),"geometry output cap or readback")
                                    geometry.append({"member":label,"source_bfres_sha256":sha(leaf),"path":rel.as_posix(),"sha256":sha(payload),"metadata":meta,"image_uris":[i.get("uri") for i in doc.get("images",[]) if "uri" in i],"image_count":len(doc.get("images",[])),"material_count":len(doc.get("materials",[])),"native_material_binding_verified":False})
                        except Exception as exc:errors.append({"stage":"GLB","member":label,"error":str(exc)})
                except Exception as exc:errors.append({"stage":"archive","error":str(exc)})
                cache[key]={"archive_sha256":sha(raw),"leaves":leaves,"bntx":textures,"geometry":geometry,"errors":errors}
            evidence=cache[key]
            if any(l["format"]=="bfres" for l in evidence["leaves"]):counts[scope+"_bfres"]+=1
            if evidence["bntx"]:counts[scope+"_brti"]+=1
            if evidence["geometry"]:counts[scope+"_geometry"]+=1
            if evidence["errors"]:counts[scope+"_errors"]+=1
            records.append({"scope":scope,"item":r["item"],"archive":src,**evidence,"geometry_converted":bool(evidence["geometry"]),"native_binding_verified":False,"runtime_verified":False})
    require(counts["remaining_gap_items"]==len(single) and counts["furniture_pilot_items"]==32,"inspection partition")
    result={"schema":"acnh-studio-model-geometry-pilot-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"gap_total":222,"gap_single_exact":len(single),"gap_multiple_exact":sum(r["classification"]=="multiple_exact_archives" for r in gaps),"gap_no_exact":sum(r["classification"]=="no_exact_archive" for r in gaps),"summary":dict(counts),"unique_inspected_archives":len(cache),"geometry_bytes":total,"records":records,"runtime_verified":False,"native_material_binding_verified":False}
    (dst/"manifest.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_MODEL_GEOMETRY_PILOT",json.dumps({k:v for k,v in result.items() if k!="records"},ensure_ascii=True))
    print("STUDIO_MODEL_GEOMETRY_ERRORS",json.dumps([{"item_id":r["item"]["item_id"],"errors":r["errors"]} for r in records if r["errors"]][:20],ensure_ascii=True))
if __name__=="__main__":main()
