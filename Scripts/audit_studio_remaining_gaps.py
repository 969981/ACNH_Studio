#!/usr/bin/env python3
"""Reconcile the exact remaining 109 thumbnail gaps against accepted artifacts.
Source/model/pixel evidence is separate from native runtime binding.
"""
import argparse,hashlib,json,subprocess,re
from collections import Counter,defaultdict
from pathlib import Path
from build_static_preview_evidence import BASELINE,require
from audit_npc_outfit_model_inventory import UPSTREAM
SUFFIX=".Nin_NX_NVN.zs"
MATERIAL_SHA="2b07ebc037c749856d84d2a105ad65601c4ff708869102997103551a33c88745"
def sha(b):return hashlib.sha256(b).hexdigest()

def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","index","geometry","materials","previews","external","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    def read(path,schema):
        raw=path.read_bytes();m=json.loads(raw)
        require(m["schema"]==schema and m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM,"manifest identity "+schema)
        return m,sha(raw)
    idx,ixsha=read(a.index,"acnh-studio-original-model-index-v1")
    geo,gsha=read(a.geometry,"acnh-studio-model-geometry-pilot-v1")
    mat,msha=read(a.materials,"acnh-studio-model-material-proof-v1")
    prev,psha=read(a.previews,"acnh-studio-model-derived-preview-v1")
    ext,esha=read(a.external,"acnh-studio-external-texture-pixel-proof-v1")
    require(msha==MATERIAL_SHA and prev["material_manifest_sha256"]==msha and ext["material_manifest_sha256"]==msha,"material chain")
    require(len(idx["records"])==11178 and len(geo["records"])==199,"source partitions")
    require(prev["summary"]["remaining_gap_passed"]==113 and prev["summary"]["remaining_gap_failed"]==2,"render partition")
    require(ext["summary"]["proven_candidates"]==413 and ext["summary"]["requests"]==156,"external proof partition")
    original={r["item"]["item_id"]:r for r in idx["records"] if r["remaining_thumbnail_gap"]}
    require(len(original)==222,"original gap count")
    repaired={r["item_id"] for r in prev["records"] if r["scope"]=="remaining_gap"}
    require(len(repaired)==113 and repaired<=original.keys(),"accepted new previews")
    remaining=set(original)-repaired;require(len(remaining)==109,"remaining gap scope")
    geometry={r["item"]["item_id"]:r for r in geo["records"] if r["scope"]=="remaining_gap"}
    material={r["item_id"]:r for r in mat["records"] if r["scope"]=="remaining_gap"}
    require(len(geometry)==167 and len(material)==143,"geometry/material partitions")
    rejected={r["item_id"]:r for r in prev["errors"] if r["scope"]=="remaining_gap"}
    require(set(rejected)=={8823,14623},"rejected render identity")
    external=defaultdict(list)
    for r in ext["records"]:external[r["item_id"]].append(r)
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    # Candidate inventory is based on casefolded exact names or a narrowly
    # delimited model family. No fuzzy prefix matches or inferred binding.
    by_fold=defaultdict(list);by_family=defaultdict(list);archive_names=[]
    family_suffix=re.compile(r"(?:ReFabric|ReBody|ReColor|ReCap|ReTex|Texture|Tex|Material|Mat|Model|Body|A|B|C)(?:[0-9]+)?$")
    for line in git("ls-tree","-r","HEAD").decode("utf-8").splitlines():
        meta,path=line.split("\t",1);mode,kind,blob=meta.split()
        if kind!="blob" or "/Model/" not in path or not path.endswith(SUFFIX):continue
        stem=Path(path).name[:-len(SUFFIX)]
        if stem.startswith("Layout_"):continue
        entry={"path":path,"git_blob":blob,"stem":stem}
        by_fold[stem.casefold()].append(entry)
        match=family_suffix.search(stem)
        if match and match.start()>0:by_family[stem[:match.start()]].append(entry)
        archive_names.append(entry)
    counts=Counter();kinds=defaultdict(Counter);textures=defaultdict(Counter);rows=[]
    for item in sorted(remaining):
        src=original[item];g=geometry.get(item);m=material.get(item)
        status=src["classification"]
        if status=="no_exact_archive":stage="no_exact_archive"
        elif status=="multiple_exact_archives":stage="multiple_exact_archives"
        elif not g or not g["geometry"]:stage="geometry_not_converted"
        elif item in rejected:stage="preview_pixel_rejected"
        else:
            require(m is not None and bool(m.get("unresolved")),"unexpected remaining geometry state")
            stage="material_blocked"
        counts[stage]+=1;kinds[src["item"]["base_kind"]][stage]+=1
        candidate_names=set()
        for field in ("internal_name","ResName"):
            v=src["item"].get(field)
            if isinstance(v,str) and v not in ("","None","0"):candidate_names.add(v)
        candidate_names.update(x for x in src["variant_model_names"] if isinstance(x,str) and x)
        alternatives={}
        if stage in ("no_exact_archive","multiple_exact_archives","geometry_not_converted"):
            known={x["path"] for x in src["archive_candidates"]}
            for name in sorted(candidate_names):
                for reason,entries in (("casefold_exact",by_fold[name.casefold()]),("delimited_family",by_family[name])):
                    for c in entries:
                        if c["path"] in known:continue
                        entry=alternatives.setdefault(c["path"],{**c,"matches":[]})
                        entry["matches"].append({"field_value":name,"mode":reason})
        ex=external[item]
        if stage=="material_blocked":
            require({r["image_index"] for r in ex}=={r["index"] for r in m["unresolved"]},"external request identity")
        for r in ex:textures[r["texture_name"]][r["status"]]+=1
        rows.append({"item":src["item"],"stage":stage,"exact_archive_candidates":src["archive_candidates"],
            "alternate_archive_candidates":list(alternatives.values()),"geometry_evidence":None if not g else {"leaves":g["leaves"],"geometry":g["geometry"],"errors":g["errors"]},
            "material_unresolved":[] if not m else m.get("unresolved",[]),
            "external_requests":[{"image_index":r["image_index"],"texture_name":r["texture_name"],"status":r["status"],"candidate_count":r["candidate_count"],"pixel_variant_count":len(r["pixel_variants"])} for r in ex],
            "preview_error":rejected.get(item),"native_binding_verified":False,"runtime_verified":False})
    require(counts==Counter({"no_exact_archive":54,"multiple_exact_archives":1,"geometry_not_converted":24,"material_blocked":28,"preview_pixel_rejected":2}),"remaining gap partition "+str(counts))
    result={"schema":"acnh-studio-remaining-gap-inventory-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"input_sha256":{"original_index":ixsha,"geometry":gsha,"materials":msha,"previews":psha,"external":esha},"summary":{"catalog_total":11178,"mapped":11069,"remaining":109,"stage_counts":dict(counts),"alternate_candidate_items":sum(bool(r["alternate_archive_candidates"]) for r in rows),"alternate_candidate_archives":len({c["path"] for r in rows for c in r["alternate_archive_candidates"]})},"kind_counts":{k:dict(v) for k,v in sorted(kinds.items())},"texture_status_counts":{k:dict(v) for k,v in sorted(textures.items())},"records":rows,"native_binding_verified":False,"runtime_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_REMAINING_GAP_INVENTORY",json.dumps({k:v for k,v in result.items() if k!="records"},ensure_ascii=True))
    print("STUDIO_REMAINING_GAP_DETAILS",json.dumps([{"item_id":r["item"]["item_id"],"name":r["item"]["internal_name"],"kind":r["item"]["base_kind"],"stage":r["stage"],"alternate_count":len(r["alternate_archive_candidates"])} for r in rows],ensure_ascii=True))
if __name__=="__main__":main()
