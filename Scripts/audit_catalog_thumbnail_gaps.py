#!/usr/bin/env python3
"""Inventory the desktop thumbnail association gaps without claiming new native links."""
import argparse
from collections import Counter,defaultdict
from contextlib import closing
import json
from pathlib import Path
import tempfile
from catalog_api import Catalog,prepare_database,sha
from benchmark_catalog_queries import require

# Match the desktop thumbnail selection scope, including its evidence priorities.
ITEMS="""WITH candidates AS (
 SELECT v.item_id,d.path,d.sha256,d.kind AS evidence,CASE WHEN d.native_icon_verified=1 THEN 0 ELSE 1 END AS priority,
 v.body_index,v.fabric_index FROM variant_variant_candidate v JOIN variant_display_image d USING(variant_key)
 UNION ALL
 SELECT c.item_id,f.canonical_png_path,f.png_sha256,'exact_stem_candidate_not_native_binding',2,0,0
 FROM item_image_candidate c JOIN historical_image_evidence h ON h.png_path=c.path
 JOIN fresh_image_source f ON f.source_path=h.source_path AND f.png_sha256=h.png_sha256
 ), ranked AS (
 SELECT *,row_number() OVER(PARTITION BY item_id ORDER BY priority,body_index,fabric_index,path,sha256) AS rank FROM candidates
 ) SELECT item_id,path,sha256,evidence FROM ranked WHERE rank=1 ORDER BY item_id"""
NPCS="""WITH ranked AS (
 SELECT res_name,png_path AS path,png_sha256 AS sha256,
 row_number() OVER(PARTITION BY res_name ORDER BY CASE WHEN category='NpcIcon' THEN 0 ELSE 1 END,png_path) AS rank
 FROM npc_image_asset WHERE status='exact' AND res_name IS NOT NULL
 ) SELECT res_name,path,sha256 FROM ranked WHERE rank=1 ORDER BY res_name"""
FIELDS=("ResName","ItemShareTextureUniqueID","ClothGroup","ItemMenu","RemakeID")
GROUPS=("ItemShareTextureUniqueID","ClothGroup","ItemMenu","RemakeID")
def token(v):
    if v is None:return None
    s=str(v).strip()
    return None if not s or s in ("0","-1","65535","4294967295","None") else s
def rows(db,sql,args=()):
    return [dict(r) for r in db.execute(sql,args)]
def main():
    p=argparse.ArgumentParser();p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    with tempfile.TemporaryDirectory() as td:
        source=prepare_database(Path(td));original=sha(source);catalog=Catalog(source)
        with closing(catalog.connect()) as db:
            existing={r["item_id"]:r for r in rows(db,ITEMS)}
            existing_npcs={r["res_name"]:r for r in rows(db,NPCS)}
            require(len(existing)==9166 and len(existing_npcs)==483,"desktop baseline differs; investigate before comparison")
            fields={r[1] for r in db.execute("PRAGMA table_info(native_item_fields)")}
            available=[f for f in FIELDS if f in fields];unavailable=sorted(set(FIELDS)-set(available))
            select=",".join('n."'+f+'" AS "'+f+'"' for f in available)
            metadata=rows(db,"SELECT m.item_id,m.internal_name,m.base_kind,m.name_CNzh"+(","+select if select else "")+
                " FROM item_metadata m JOIN native_item_fields n USING(item_id) ORDER BY m.item_id")
            require(len(metadata)==11178 and len({r["item_id"] for r in metadata})==11178,"metadata identity")
            by_name=defaultdict(list);by_fold=defaultdict(list)
            image_rows=rows(db,"SELECT source_path,native_name,canonical_png_path,png_sha256 FROM fresh_image_source ORDER BY source_path")
            require(len(image_rows)==32626,"fresh image source scope")
            for im in image_rows:
                # Source family classification only; no inferred item binding.
                if any(part in ("NpcIcon","NpcBromide") for part in im["source_path"].split("/")):continue
                by_name[im["native_name"]].append(im);by_fold[im["native_name"].casefold()].append(im)
            peers={f:defaultdict(list) for f in GROUPS if f in available}
            for r in metadata:
                if r["item_id"] not in existing:continue
                for f,groups in peers.items():
                    v=token(r.get(f))
                    if v is not None:groups[v].append(r["item_id"])
            missing=[];kind_counts=Counter();signal_counts=Counter()
            for r in metadata:
                if r["item_id"] in existing:continue
                names={str(r[f]) for f in ("ResName","internal_name") if r.get(f)}
                exact={im["source_path"]:im for name in names for im in by_name.get(name,[])}
                folded={im["source_path"]:im for name in names for im in by_fold.get(name.casefold(),[]) if im["source_path"] not in exact}
                signals={}
                if exact:signals["exact_native_name_candidate"]={"count":len(exact),"examples":list(exact.values())[:8]}
                if folded:signals["casefold_native_name_candidate"]={"count":len(folded),"examples":list(folded.values())[:8]}
                for f,groups in peers.items():
                    v=token(r.get(f));ids=groups.get(v,[]) if v is not None else []
                    if ids:
                        signals[f+"_peer_candidate"]={"value":v,"count":len(ids),"examples":[{"item_id":i,**{k:v for k,v in existing[i].items() if k!="item_id"}} for i in ids[:8]]}
                for key in signals:signal_counts[key]+=1
                if not signals:signal_counts["no_candidate_in_audited_fields"]+=1
                kind_counts[str(r["base_kind"])]+=1
                missing.append({"item":r,"candidate_signals":signals,"native_binding_verified":False})
            require(len(missing)==2012,"unexpected item gap")
            npc_sources=rows(db,"SELECT res_name FROM npc_npc_identity ORDER BY res_name")
            assets=rows(db,"SELECT original_rom_path,png_path,png_sha256,native_name,declared_res_name,res_name,status,category FROM npc_image_asset ORDER BY original_rom_path")
            npc_missing=[]
            for n in npc_sources:
                key=n["res_name"]
                if key in existing_npcs:continue
                folded=key.casefold()
                candidates=[im for im in assets if im["declared_res_name"]==key or im["native_name"].casefold()==folded or (len(folded)>=3 and folded in im["native_name"].casefold())]
                npc_missing.append({"res_name":key,"candidate_count":len(candidates),"candidate_examples":candidates[:32],"native_binding_verified":False})
            require(len(npc_missing)==6,"unexpected NPC gap")
            report={"schema":"acnh-thumbnail-gap-v1","source_sha256":original,
                "item_total":11178,"item_mapped":len(existing),"item_missing":len(missing),
                "npc_total":len(npc_sources),"npc_mapped":len(existing_npcs),"npc_missing":len(npc_missing),
                "available_native_fields":available,"unavailable_native_fields":unavailable,
                "missing_item_kind_counts":dict(kind_counts.most_common()),
                "candidate_signal_counts_nonexclusive":dict(signal_counts.most_common()),
                "missing_items":missing,"missing_npcs":npc_missing,
                "scope":"candidate triage only; name/peer similarity is not native binding; no database changes"}
        require(sha(source)==original,"source database changed")
        a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n","utf-8")
        summary={k:v for k,v in report.items() if k not in ("missing_items","missing_npcs")}
        summary["npc_gap_examples"]=[{"res_name":v["res_name"],"candidate_count":v["candidate_count"]} for v in npc_missing]
        print(json.dumps(summary,ensure_ascii=True))
if __name__=="__main__":main()
