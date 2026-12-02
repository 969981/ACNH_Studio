#!/usr/bin/env python3
"""Export actual original NPC outfit material pixels and attempt geometry conversion.

PNG material textures are NOT item icons. Decoder filenames are NOT certified
BRTI identities unless separately proven. FMDL magic alone is not geometry.
"""
import argparse,hashlib,json,subprocess,tempfile,shutil
from pathlib import Path
from collections import Counter
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,valid_bntx_slices,parse_bntx,MAX_SIZE
from acnh303_babybed_texture_export import convert
from acnh303_media_l3 import validate_glb,validate_png
from audit_npc_outfit_shared_models import glb_parts
from urllib.parse import unquote, urlsplit
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require

def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--upstream",type=Path,required=True)
    p.add_argument("--evidence",type=Path,required=True)
    p.add_argument("--wimgt",type=Path,required=True)
    p.add_argument("--wmdlt",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    report=json.loads(a.evidence.read_text("utf-8"))
    require(report["source_sha256"]==BASELINE and report["upstream_commit"]==UPSTREAM and len(report["records"])==165,"evidence identity")
    root=a.output.resolve();root.mkdir(parents=True,exist_ok=True)
    require(not root.is_relative_to(a.upstream.resolve()),"cannot write into original source")
    summary=Counter();records=[];total_bytes=0
    for row in report["records"]:
        src=row["archive"];item=row["item"]["item_id"];data=git("show",UPSTREAM+":"+src["path"])
        require(len(data)<=MAX_SIZE and sha(data)==row["source_sha256"],"source SHA256 mismatch")
        require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==src["git_blob"],"blob mismatch")
        expected={(v["member"],v["offset"]):v for v in row["bntx"]};seen=set()
        record={"item_id":item,"archive":src,"source_sha256":sha(data),"bntx":[],"geometry_attempts":[],"errors":[]}
        summary["archives"]+=1
        for idx,(label,leaf) in enumerate(nested_files(data,src["path"],af)):
            fmt=af.detect(leaf)
            for offset,bn in ([(0,leaf)] if fmt=="bntx" else list(valid_bntx_slices(leaf))):
                key=(label,offset);ev=expected[key];seen.add(key)
                require(sha(bn)==ev["bntx_sha256"] and parse_bntx(bn)==ev["textures"],"BRTI evidence changed")
                native=ev["textures"];summary["expected_textures"]+=len(native)
                entry={"member":label,"offset":offset,"bntx_sha256":sha(bn),"native_textures":native,"pngs":[]}
                record["bntx"].append(entry)
                try:
                    with tempfile.TemporaryDirectory() as tmp:
                        checked=convert(a.wimgt.resolve(),bn,Path(tmp),180)
                        require(len(checked)==len(native),"PNG count does not match native BRTI count")
                        require(Counter((r["width"],r["height"]) for _,r,_ in checked)==Counter((t["width"],t["height"]) for t in native),"PNG dimension multiset differs")
                        for i,(path,raster,meta) in enumerate(checked):
                            relative=Path("textures")/str(item)/f"{idx}_{offset:x}"/f"{i:03d}.png"
                            dest=root/relative;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(path,dest)
                            raw=dest.read_bytes();require(sha(raw)==meta["sha256"],"published PNG hash mismatch")
                            total_bytes+=len(raw);require(total_bytes<=2*1024**3,"artifact byte cap")
                            candidates=[t["name"] for t in native if (t["width"],t["height"])==(raster["width"],raster["height"])]
                            entry["pngs"].append({"path":relative.as_posix(),"sha256":sha(raw),"width":raster["width"],"height":raster["height"],
                                "decoder_output_name":path.name,"brti_dimension_candidates":candidates,"brti_identity_verified":False})
                        summary["validated_pngs"]+=len(entry["pngs"])
                except Exception as e:record["errors"].append({"stage":"texture","member":label,"error":str(e)})
            if fmt=="bfres" and b"FMDL" in leaf:
                summary["geometry_candidate_leaves"]+=1
                ge={"member":label,"source_sha256":sha(leaf),"outputs":[]}
                record["geometry_attempts"].append(ge)
                try:
                    with tempfile.TemporaryDirectory() as td:
                        t=Path(td);inp=t/"input.bfres";inp.write_bytes(leaf)
                        proc=subprocess.run([str(a.wmdlt.resolve()),"DECODE",str(inp),"--dest",str(t/"output.glb")],capture_output=True,text=True,timeout=180)
                        files=sorted(t.rglob("*.glb"))
                        require(proc.returncode==0 and files,f"decoder exit={proc.returncode}, glb={len(files)}, stderr={proc.stderr[-400:]}")
                        for i,glb in enumerate(files):
                            meta=validate_glb(glb)
                            relative=Path("models")/str(item)/f"{idx}_{i}.glb"
                            dest=root/relative;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(glb,dest)
                            raw=dest.read_bytes();total_bytes+=len(raw);require(total_bytes<=2*1024**3,"artifact byte cap")
                            doc,_=glb_parts(raw)
                            external=[]
                            for im in doc.get("images",[]):
                                uri=im.get("uri","")
                                if not uri or uri.startswith("data:"):continue
                                parsed=urlsplit(uri);name=unquote(parsed.path)
                                rel=Path(name)
                                safe=not(parsed.scheme or parsed.netloc or parsed.query or parsed.fragment or rel.is_absolute() or ".." in rel.parts or "\\" in name or ":" in name)
                                entry={"uri":uri,"status":"unsafe_uri" if not safe else "not_emitted"}
                                if safe:
                                    original=(glb.parent/rel).resolve()
                                    if original.is_relative_to(t.resolve()) and original.is_file():
                                        # Keep the exact decoder-emitted bytes, not an inferred texture.
                                        raster=validate_png(original)
                                        payload=original.read_bytes()
                                        external_path=Path("decoder-sidecars")/str(item)/f"{idx}_{i}"/rel
                                        external_dest=root/external_path;external_dest.parent.mkdir(parents=True,exist_ok=True)
                                        if external_dest.exists():require(external_dest.read_bytes()==payload,"sidecar collision")
                                        else:
                                            external_dest.write_bytes(payload);total_bytes+=len(payload)
                                        require(total_bytes<=2*1024**3,"artifact byte cap")
                                        entry.update(status="decoder_emitted",path=external_path.as_posix(),sha256=sha(payload),width=raster["width"],height=raster["height"])
                                external.append(entry)
                                summary["external_uri_records"]+=1
                                if entry["status"]=="decoder_emitted":summary["decoder_sidecar_records"]+=1
                            ge["outputs"].append({"path":relative.as_posix(),"sha256":sha(raw),"metadata":meta,"external_images":external})
                            summary["validated_glb"]+=1
                except Exception as e:record["errors"].append({"stage":"geometry","member":label,"error":str(e)})
        require(seen==set(expected),"BNTX scope changed")
        if record["bntx"] and all(len(v["pngs"])==len(v["native_textures"]) for v in record["bntx"]):summary["fully_decoded_texture_items"]+=1
        if any(v["outputs"] for v in record["geometry_attempts"]):summary["geometry_output_items"]+=1
        if not record["geometry_attempts"]:summary["no_fmdl_candidate_items"]+=1
        if record["errors"]:summary["items_with_errors"]+=1
        records.append(record)
    require(summary["archives"]==165 and summary["expected_textures"]==550,"full scope")
    result={"schema":"acnh-npc-outfit-pixel-export-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,
        "summary":dict(summary),"output_bytes":total_bytes,"composite_item_icons_generated":0,"native_material_binding_verified":False,
        "runtime_verified":False,"records":records}
    (root/"manifest.json").write_text(json.dumps(result,indent=2,ensure_ascii=False)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k!="records"},ensure_ascii=True))
    # Partial conversion reports are always uploaded, but pixel parity is a strict gate.
    require(summary["validated_pngs"]==550 and summary["fully_decoded_texture_items"]==165,"texture conversion incomplete")
if __name__=="__main__":main()
