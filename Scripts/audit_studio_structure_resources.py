#!/usr/bin/env python3
"""Recover explicit original bridge/slope table associations and inspect shared snow BRTI sources.
Inventory only: no native shader/runtime claim or arbitrary variant selection.
"""
import argparse,csv,hashlib,io,json,re,subprocess
from collections import defaultdict,Counter
from pathlib import Path
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,valid_bntx_slices,parse_bntx,MAX_SIZE
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require
SUFFIX=".Nin_NX_NVN.zs"
TABLES={
    "bridge_type":("UnPack/1/Bcsv/StructureBridgeTypeParam.csv","413414171bc97b27cea6fc73f101999f50c127fb",9),
    "bridge_model":("UnPack/1/Bcsv/StructureBridgeParam.csv","b9060b246b99df251080731f7f341c66cda0f129",54),
    "slope":("UnPack/1/Bcsv/StructureSlopeParam.csv","51f8d3ea761f98d4f9c123daa2e69f724cf9b769",9)}
TARGET="mWinterSnow_Nrm"
def sha(b):return hashlib.sha256(b).hexdigest()
def blob_sha(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","gaps","output"):p.add_argument("--"+k,type=Path,required=True)
    p.add_argument("--complete-snow-scan",action="store_true",help="Inspect all pinned seasonal candidates, not just the initial 500.")
    a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    raw=a.gaps.read_bytes();gaps=json.loads(raw)
    require(gaps["schema"]=="acnh-studio-remaining-gap-inventory-v1" and gaps["source_sha256"]==BASELINE and gaps["upstream_commit"]==UPSTREAM and len(gaps["records"])==109,"gap identity")
    target={r["item"]["item_id"]:r for r in gaps["records"] if r["item"]["base_kind"] in ("BridgeItem","SlopeItem")}
    require(set(target)==set(range(5863,5871))|set(range(5912,5920)),"structure scope")
    tables={};sources={}
    for name,(path,blob,count) in TABLES.items():
        b=git("show",UPSTREAM+":"+path);require(blob_sha(b)==blob,"table git blob "+name)
        rows=list(csv.DictReader(io.StringIO(b.decode("utf-8-sig"))))
        require(len(rows)==count and len({r["_row_index"] for r in rows})==count,"table count "+name)
        tables[name]=rows;sources[name]={"path":path,"git_blob":blob,"sha256":sha(b),"rows":count}
    bridges=defaultdict(list)
    for r in tables["bridge_model"]:bridges[int(r["hash_EE9CE68D"])].append(r)
    require(len(bridges)==9 and all(len(v)==6 for v in bridges.values()),"bridge type-model partition")
    tree=defaultdict(list);snow_candidates={}
    # Broader than the previous Model-only scan: inspect seasonal/common
    # archive names in original unpacked resource directories, not derived PNGs.
    seasonal=re.compile(r"(snow|winter|season|weather|common|shared|global|fieldtex|terrain)",re.I)
    for line in git("ls-tree","-r","HEAD").decode("utf-8").splitlines():
        meta,path=line.split("\t",1);mode,kind,blob=meta.split()
        if kind!="blob" or not re.search(r"_NCA/\d+/",path):continue
        name=Path(path).name
        if "/Model/" in path and name.endswith(SUFFIX):
            stem=name[:-len(SUFFIX)];tree[stem].append({"path":path,"git_blob":blob,"stem":stem})
        if re.search(r"\.(?:zs|sarc|pack|bfres|bntx)$",name,re.I) and not name.startswith("Layout_") and seasonal.search(name):
            snow_candidates[path]=blob
    records=[];counts=Counter()
    for r in tables["bridge_type"]:
        item=int(r["hash_C33A894E"]);typ=int(r["hash_54706054"])
        if item not in target:continue
        require(target[item]["item"]["internal_name"]==r["hash_68CF5938"],"bridge item identity")
        variants=[]
        for m in bridges[typ]:
            name=m["hash_39B5A93D"];matches=tree[name]
            variants.append({"model_row":m,"model_name":name,"archives":matches})
            counts["bridge_variant_rows"]+=1;counts["bridge_variants_with_archive"]+=bool(matches)
        records.append({"item_id":item,"kind":"BridgeItem","type_row":r,"variants":variants,"native_runtime_binding_verified":False})
    for r in tables["slope"]:
        item=int(r["hash_C33A894E"])
        if item not in target:continue
        name=r["hash_39B5A93D"];require(target[item]["item"]["internal_name"]==name,"slope item identity")
        matches=tree[name];counts["slope_rows"]+=1;counts["slope_rows_with_archive"]+=bool(matches)
        records.append({"item_id":item,"kind":"SlopeItem","type_row":r,"variants":[{"model_name":name,"archives":matches}],"native_runtime_binding_verified":False})
    require(len(records)==16 and counts["bridge_variant_rows"]==48 and counts["slope_rows"]==8,"structure identity partition")
    # Bounded targeted inventory. If more than the cap, report unscanned candidates
    # rather than asserting exhaustive coverage.
    require(len(snow_candidates)>0,"seasonal archive candidate domain")
    ordered=sorted(snow_candidates,key=lambda p:(not bool(re.search(r"snow|winter",Path(p).name,re.I)),not bool(re.search(r"common|shared|global",Path(p).name,re.I)),p))
    selected=ordered if a.complete_snow_scan else ordered[:500];found=[];errors=[];scanned=0
    scanned_archives=[]
    for path in selected:
        blob=snow_candidates[path]
        try:
            raw=git("show",UPSTREAM+":"+path)
            require(len(raw)<=MAX_SIZE and blob_sha(raw)==blob,"original blob identity")
            for label,leaf in nested_files(raw,path,af):
                for off,bn in ([(0,leaf)] if af.detect(leaf)=="bntx" else valid_bntx_slices(leaf)):
                    for t in parse_bntx(bn):
                        if t["name"]==TARGET:
                            found.append({"path":path,"git_blob":blob,"archive_sha256":sha(raw),"member":label,"offset":off,"bntx_sha256":sha(bn),"texture":t})
            scanned+=1;scanned_archives.append({"path":path,"git_blob":blob,"archive_sha256":sha(raw)})
        except Exception as e:errors.append({"path":path,"error":str(e)})
    result={"schema":"acnh-studio-structure-resource-inventory-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"gap_sha256":sha(a.gaps.read_bytes()),"source_tables":sources,"summary":{"structure_items":16,**dict(counts),"snow_texture_name":TARGET,"snow_archive_candidates":len(ordered),"snow_archives_attempted":len(selected),"snow_archives_scanned":scanned,"snow_unscanned":len(ordered)-len(selected),"snow_exact_brti_matches":len(found),"snow_archive_errors":len(errors)},"records":sorted(records,key=lambda r:r["item_id"]),"snow_scanned_archives":scanned_archives,"snow_matches":found,"snow_errors":errors,"native_runtime_binding_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_STRUCTURE_RESOURCE_INVENTORY",json.dumps(result["summary"]))
    print("STUDIO_STRUCTURE_SNOW_MATCHES",json.dumps(found[:20],ensure_ascii=True))
    print("STUDIO_STRUCTURE_ARCHIVE_ERRORS",json.dumps(errors[:10],ensure_ascii=True))
if __name__=="__main__":main()
