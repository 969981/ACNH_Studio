#!/usr/bin/env python3
"""Read-only exact original model archive inventory for the entire catalog.

Association candidates only: no native loader, geometry or thumbnail promotion.
"""
import argparse,json,tempfile,subprocess,re
from collections import Counter,defaultdict
from contextlib import closing
from pathlib import Path
from catalog_api import Catalog,prepare_database,sha
from audit_catalog_thumbnail_gaps import rows
from build_static_preview_evidence import BASELINE,require
from audit_npc_outfit_model_inventory import UPSTREAM
SUFFIX=".Nin_NX_NVN.zs"
def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","gaps","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    gaps=json.loads(a.gaps.read_text("utf-8"));require(gaps["source_sha256"]==BASELINE and gaps["missing"]==430,"gap identity")
    outfit={r["item"]["item_id"] for r in gaps["records"] if r["item"]["base_kind"]=="NpcOutfit"}
    remake={r["item"]["item_id"] for r in gaps["records"] if r["candidates"]}
    gap_ids={r["item"]["item_id"] for r in gaps["records"]}-outfit-remake
    require(len(outfit)==165 and len(remake)==43 and not outfit&remake and len(gap_ids)==222,"final gap partition")
    index=defaultdict(list);archive_count=0;layout_excluded=0
    for line in git("ls-tree","-r","HEAD").decode("utf-8").splitlines():
        header,path=line.split("\t",1);mode,kind,blob=header.split()
        if kind!="blob" or "/Model/" not in path or not path.endswith(SUFFIX):continue
        stem=Path(path).name[:-len(SUFFIX)];archive_count+=1
        if stem.startswith("Layout_"):layout_excluded+=1;continue
        index[stem].append({"path":path,"git_blob":blob,"stem":stem})
    counts=Counter();kinds=defaultdict(Counter);records=[];owners=defaultdict(set)
    with tempfile.TemporaryDirectory() as td:
        dbpath=prepare_database(Path(td));require(sha(dbpath)==BASELINE,"catalog identity")
        with closing(Catalog(dbpath).connect()) as db:
            meta=rows(db,"SELECT m.item_id,m.internal_name,m.base_kind,m.name_CNzh,n.ResName FROM item_metadata m JOIN native_item_fields n USING(item_id) ORDER BY m.item_id")
            parents=rows(db,"SELECT item_id,model_name FROM variant_variant_parent")
            models=defaultdict(set)
            for r in parents:
                if isinstance(r["model_name"],str) and r["model_name"]:models[r["item_id"]].add(r["model_name"])
            require(len(meta)==11178 and len({r["item_id"] for r in meta})==11178,"catalog scope")
            for r in meta:
                item=r["item_id"];kind=str(r["base_kind"]);names=defaultdict(set)
                for k in ("internal_name","ResName"):
                    v=r[k]
                    if isinstance(v,str) and v and v not in ("None","0"):names[v].add(k)
                for v in models[item]:names[v].add("variant_model_name")
                candidates={}
                for name,fields in sorted(names.items()):
                    for arc in index.get(name,[]):
                        entry=candidates.setdefault(arc["path"],{**arc,"matches":[]})
                        entry["matches"].append({"value":name,"fields":sorted(fields)})
                        owners[arc["path"]].add(item)
                status="single_exact_archive" if len(candidates)==1 else "multiple_exact_archives" if candidates else "no_exact_archive"
                counts[status]+=1;kinds[kind][status]+=1
                if item in gap_ids:counts["remaining_gap_"+status]+=1
                if item in outfit:counts["outfit_control_"+status]+=1
                records.append({"item":r,"variant_model_names":sorted(models[item]),"classification":status,"remaining_thumbnail_gap":item in gap_ids,"archive_candidates":list(candidates.values()),"selected_archive":None,"native_binding_verified":False,"geometry_verified":False,"runtime_verified":False})
        require(sha(dbpath)==BASELINE,"immutable source")
    require(sum(counts[k] for k in ("single_exact_archive","multiple_exact_archives","no_exact_archive"))==11178,"partition")
    require(sum(counts["remaining_gap_"+k] for k in ("single_exact_archive","multiple_exact_archives","no_exact_archive"))==222,"remaining partition")
    for r in records:
        for c in r["archive_candidates"]:c["catalog_owner_ids"]=sorted(owners[c["path"]])
    result={"schema":"acnh-studio-original-model-index-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"archive_count":archive_count,"layout_excluded":layout_excluded,"unique_exact_stems":len(index),"summary":dict(counts),"kind_counts":{k:dict(v) for k,v in sorted(kinds.items())},"unique_candidate_archives":len(owners),"shared_candidate_archives":sum(len(v)>1 for v in owners.values()),"records":records,"native_binding_verified":False,"geometry_verified":False,"runtime_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_ORIGINAL_MODEL_INDEX",json.dumps({k:v for k,v in result.items() if k!="records"},ensure_ascii=True))
    print("STUDIO_REMAINING_GAP_MODEL_EXAMPLES",json.dumps([{"item_id":r["item"]["item_id"],"kind":r["item"]["base_kind"],"name":r["item"]["internal_name"],"candidates":[c["stem"] for c in r["archive_candidates"]]} for r in records if r["remaining_thumbnail_gap"] and r["archive_candidates"]][:30],ensure_ascii=True))
if __name__=="__main__":main()
