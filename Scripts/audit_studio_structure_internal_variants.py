#!/usr/bin/env python3
"""Inspect bridge parent archives and exact variant name occurrences.

A string occurrence or exported glTF name is evidence, not proof of the native
model-selection route. No geometry or texture is substituted.
"""
import argparse,hashlib,json,subprocess,re
from collections import Counter,defaultdict
from pathlib import Path
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,valid_bntx_slices,parse_bntx,MAX_SIZE
from audit_npc_outfit_shared_models import checked,glb_parts
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require
from audit_studio_structure_resources import SUFFIX,TARGET,sha,blob_sha

def name_hits(data,name):
    # Exact token, not a prefix of a longer model identifier.
    token=name.encode("ascii")
    return [m.start() for m in re.finditer(re.escape(token)+b"\x00",data)
            if m.start()==0 or not re.match(rb"[A-Za-z0-9_]",data[m.start()-1:m.start()])]

def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","gaps","structure","geometry","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    def read(path,schema):
        b=path.read_bytes();v=json.loads(b)
        require(v["schema"]==schema and v["source_sha256"]==BASELINE and v["upstream_commit"]==UPSTREAM,"source identity")
        return v,sha(b)
    gaps,gsha=read(a.gaps,"acnh-studio-remaining-gap-inventory-v1")
    structure,ssha=read(a.structure,"acnh-studio-structure-resource-inventory-v1")
    geo,geosha=read(a.geometry/"manifest.json","acnh-studio-model-geometry-pilot-v1")
    require(gsha==structure["gap_sha256"] and geosha==gaps["input_sha256"]["geometry"],"source chain")
    bridge={r["item"]["item_id"]:r for r in gaps["records"] if r["item"]["base_kind"]=="BridgeItem"}
    slope={r["item"]["item_id"]:r for r in gaps["records"] if r["item"]["base_kind"]=="SlopeItem"}
    require(len(bridge)==8 and len(slope)==8,"structure scope")
    variants={r["item_id"]:r for r in structure["records"]}
    geom={r["item"]["item_id"]:r for r in geo["records"] if r["scope"]=="remaining_gap"}
    counts=Counter();rows=[];errors=[]
    for item,r in sorted({**bridge,**slope}.items()):
        v=variants[item];names=[x["model_name"] for x in v["variants"]]
        require(len(names)==(6 if item in bridge else 1) and len(set(names))==len(names),"variant count")
        evidence={name:{"bfres_name_hits":[],"glb_name_hits":[]} for name in names}
        archives=r["exact_archive_candidates"]
        require(bool(archives),"original parent archive")
        for arc in archives:
            path=arc["path"];blob=arc["git_blob"]
            try:
                raw=git("show",UPSTREAM+":"+path)
                require(len(raw)<=MAX_SIZE and blob_sha(raw)==blob,"parent blob identity")
                if item in geom and geom[item]["archive"]["path"]==path:
                    require(sha(raw)==geom[item]["archive_sha256"],"pilot archive identity")
                leaves=[];textures=[]
                for member,leaf in nested_files(raw,path,af):
                    fmt=af.detect(leaf);record={"member":member,"format":fmt,"sha256":sha(leaf),"bytes":len(leaf)}
                    if fmt=="bfres":
                        record["markers"]={k:leaf.count(k.encode()) for k in ("FMDL","FSHP","FVTX","FMAT")}
                        for name in names:
                            hits=name_hits(leaf,name)
                            if hits:evidence[name]["bfres_name_hits"].append({"archive_path":path,"member":member,"bfres_sha256":sha(leaf),"offsets":hits[:64],"count":len(hits)})
                        record["snow_reference_offsets"]=name_hits(leaf,TARGET)[:64]
                    for off,bn in ([(0,leaf)] if fmt=="bntx" else valid_bntx_slices(leaf)):
                        textures.append({"member":member,"offset":off,"bntx_sha256":sha(bn),"textures":parse_bntx(bn)})
                    leaves.append(record)
                counts["parent_archives_scanned"]+=1
                rows.append({"item_id":item,"archive":arc,"archive_sha256":sha(raw),"leaves":leaves,"bntx":textures})
            except Exception as exc:errors.append({"item_id":item,"archive_path":path,"error":str(exc)})
        # Validate existing converted geometry; extract exact names only, not
        # ordinal matches or approximate substring mappings.
        if item in geom:
            for model in geom[item]["geometry"]:
                try:
                    raw=checked(a.geometry.resolve(),model)
                    doc,_=glb_parts(raw)
                    refs=[]
                    for kind in ("nodes","meshes","materials","scenes"):
                        for i,x in enumerate(doc.get(kind,[])):
                            name=x.get("name")
                            if isinstance(name,str):refs.append({"kind":kind,"index":i,"name":name})
                    for name in names:
                        matches=[x for x in refs if x["name"]==name]
                        if matches:evidence[name]["glb_name_hits"].append({"source_glb_sha256":sha(raw),"names":matches})
                    counts["glb_scanned"]+=1
                except Exception as exc:errors.append({"item_id":item,"model":model["path"],"error":str(exc)})
        for name,x in evidence.items():
            kind="bridge" if item in bridge else "slope"
            counts[kind+"_variants"]+=1
            if x["bfres_name_hits"]:counts[kind+"_bfres_exact_name"]+=1
            if x["glb_name_hits"]:counts[kind+"_glb_exact_name"]+=1
            if x["bfres_name_hits"] and x["glb_name_hits"]:counts[kind+"_both_exact_name"]+=1
        v["internal_name_evidence"]=evidence
    require(counts["bridge_variants"]==48 and counts["slope_variants"]==8,"variant partition")
    result={"schema":"acnh-studio-structure-internal-variants-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"input_sha256":{"gaps":gsha,"structure":ssha,"geometry":geosha},"summary":{**dict(counts),"errors":len(errors)},"records":sorted(variants.values(),key=lambda r:r["item_id"]),"archives":rows,"errors":errors,"native_runtime_binding_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_STRUCTURE_INTERNAL_VARIANTS",json.dumps(result["summary"]))
    print("STUDIO_STRUCTURE_INTERNAL_DETAILS",json.dumps([{"item_id":item,"exact_names":{name:{"bfres":len(e["bfres_name_hits"]),"glb":len(e["glb_name_hits"])} for name,e in r["internal_name_evidence"].items()}} for item,r in sorted(variants.items())],ensure_ascii=True))
    print("STUDIO_STRUCTURE_INTERNAL_ERRORS",json.dumps(errors[:20],ensure_ascii=True))
if __name__=="__main__":main()
