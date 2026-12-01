#!/usr/bin/env python3
"""Broaden no-FMDL archive investigation to the full original model tree."""
import argparse,json,re,subprocess
from pathlib import Path
from collections import Counter,defaultdict
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require

SUFFIX=".Nin_NX_NVN.zs"
def main():
    p=argparse.ArgumentParser();p.add_argument("--upstream",type=Path,required=True);p.add_argument("--native",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args]).decode("utf-8")
    require(git("rev-parse","HEAD").strip()==UPSTREAM,"source identity")
    evidence=json.loads(a.native.read_text("utf-8"));require(evidence["source_sha256"]==BASELINE and evidence["upstream_commit"]==UPSTREAM,"report identity")
    inventory=[]
    for line in git("ls-tree","-r","HEAD").splitlines():
        head,path=line.split("\t",1);mode,kind,blob=head.split()
        if kind!="blob" or "/Model/" not in path or not path.endswith(SUFFIX):continue
        stem=Path(path).name[:-len(SUFFIX)]
        if stem.startswith("Layout_"):continue
        inventory.append({"path":path,"blob":blob,"stem":stem})
    original_ids={r["archive"]["path"]:r["item"]["item_id"] for r in evidence["records"]}
    records=[];counts=Counter()
    for r in evidence["records"]:
        if any(x.get("model_header_candidates",{}).get("FMDL",0)>0 for x in r["leaves"]):continue
        stem=r["archive"]["stem"]
        # Name-family heuristics are triage only: strip terminal color/number
        # suffixes, not arbitrary interior text.
        bases={stem}
        for pattern in (r"(?i)(?:_?(?:Tex|Texture|Color|Variation|Variant|ReBody|ReFabric))\d*$",r"[_-]?[0-9]+$",r"(?i)(?:_?(?:Red|Blue|Green|White|Black|Yellow|Brown|Pink|Purple|Gray|Grey|Orange))$"):
            value=re.sub(pattern,"",stem)
            if len(value)>=5:bases.add(value)
        brti=sorted({t["name"] for bn in r["bntx"] for t in bn["textures"]})
        candidates=[]
        for m in inventory:
            if m["path"]==r["archive"]["path"]:continue
            name=m["stem"];reasons=[]
            for base in sorted(bases):
                if name==base:reasons.append("exact_base:"+base)
                elif len(base)>=7 and (name.startswith(base) or base.startswith(name) and len(name)>=7):reasons.append("prefix_family:"+base)
            if name in brti:reasons.append("exact_brti_stem")
            if reasons:candidates.append({**m,"reasons":reasons,"known_outfit_item_id":original_ids.get(m["path"])})
        counts["items"]+=1
        if candidates:counts["has_family_candidates"]+=1
        if any(v["known_outfit_item_id"] is None for v in candidates):counts["has_external_inventory_candidate"]+=1
        if any(any(x.startswith("exact_base:") for x in v["reasons"]) for v in candidates):counts["has_exact_base_candidate"]+=1
        records.append({"item":r["item"],"archive":r["archive"],"bases":sorted(bases),"brti_names":brti,"candidates":candidates,"selected_geometry":None,"native_geometry_binding_verified":False})
    require(len(records)==37,"gap scope")
    result={"schema":"acnh-npc-outfit-base-geometry-tree-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"original_model_tree_count":len(inventory),"summary":dict(counts),"records":records,"resolved":0}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k!="records"},ensure_ascii=True))
    print("NPC_OUTFIT_BASE_EXAMPLES",json.dumps([{"item":r["item"]["item_id"],"stem":r["archive"]["stem"],"brti":r["brti_names"],"candidate_stems":[c["stem"] for c in r["candidates"][:10]]} for r in records[:8]],ensure_ascii=True))
if __name__=="__main__":main()
