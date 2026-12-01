#!/usr/bin/env python3
"""Reconcile final 430 missing associations without choosing speculative images."""
import argparse
from collections import Counter,defaultdict
from contextlib import closing
import json
from pathlib import Path
import re
import tempfile
from catalog_api import Catalog,prepare_database,sha
from audit_catalog_thumbnail_gaps import ITEMS, rows
from build_static_preview_evidence import BASELINE,require,photo_candidate,unique_candidate

def family(im):
    p=Path(im["source_path"]).name
    suffix="_"+im["native_name"]+".Nin_NX_NVN.zs"
    return p[len("Layout_"):-len(suffix)] if p.startswith("Layout_") and p.endswith(suffix) else "other"

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--baseline",type=Path,required=True)
    p.add_argument("--photos",type=Path,required=True)
    p.add_argument("--pairs",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    baseline=json.loads(a.baseline.read_text("utf-8"))
    audit=json.loads(a.photos.read_text("utf-8"))
    pairs=json.loads(a.pairs.read_text("utf-8"))
    require(all(r["source_sha256"]==BASELINE for r in (baseline,audit,pairs)),"source identity")
    photos={s["item_id"] for s in audit["photo_slot_evidence"] if s["body_index"]==0 and photo_candidate(s)[0]}
    unique={r["item"]["item_id"] for r in audit["exact_name_candidates"] if unique_candidate(r)[0]}
    clothing={r["item"]["item_id"] for r in pairs["records"] if r["native_binding_verified"] is False}
    require((len(photos),len(unique),len(clothing))==(479,497,606),"verified static domains")
    old={r["item"]["item_id"]:r for r in baseline["missing_items"]}
    covered=photos|unique|clothing
    require(len(old)==2012 and len(covered)==1582 and covered<=old.keys(),"reconciliation")
    missing=set(old)-covered
    require(len(missing)==430,"final missing scope")
    with tempfile.TemporaryDirectory() as td:
        source=prepare_database(Path(td));require(sha(source)==BASELINE,"source identity")
        with closing(Catalog(source).connect()) as db:
            mapped={r["item_id"] for r in rows(db,ITEMS)}
            require(len(mapped)==9166 and not mapped&covered,"baseline overlap")
            images=rows(db,"SELECT source_path,native_name,canonical_png_path,png_sha256,width,height FROM fresh_image_source ORDER BY source_path")
            require(len(images)==32626,"fresh source scope")
            by_name=defaultdict(list);by_fold=defaultdict(list);by_base=defaultdict(list)
            for im in images:
                im["family"]=family(im)
                by_name[im["native_name"]].append(im)
                by_fold[im["native_name"].casefold()].append(im)
                name=im["native_name"]
                base=re.sub(r"_Remake_[0-9]+_[0-9]+$","",name)
                if base!=name:by_base[base].append(im)
            cols={r[1] for r in db.execute("PRAGMA table_info(native_item_fields)")}
            meta=rows(db,"SELECT m.item_id,m.internal_name,m.base_kind,m.name_CNzh,n.ResName FROM item_metadata m JOIN native_item_fields n USING(item_id)")
            require(len(meta)==11178 and {r["item_id"] for r in meta}==mapped|covered|missing,"full domain partition")
            # Read exact variant records and image archive links, not inferred names.
            parent_cols={r[1] for r in db.execute("PRAGMA table_info(variant_variant_parent)")}
            parent_fields=[k for k in ("item_id","internal_name","model_name","kind_label","remake_id","body_count","fabric_count") if k in parent_cols]
            parents={r["item_id"]:r for r in rows(db,"SELECT "+",".join(parent_fields)+" FROM variant_variant_parent")}
            all_rows=[]; kinds=Counter();primary=Counter();signals=Counter();families=Counter()
            for item in sorted(missing):
                previous=old[item];m=previous["item"];parent=parents.get(item)
                names={v for v in (m.get("ResName"),m.get("internal_name"),(parent or {}).get("model_name")) if isinstance(v,str) and v}
                candidates={}
                for name in sorted(names):
                    for mode,entries in (("exact",by_name[name]),("casefold",by_fold[name.casefold()]),("remake_base",by_base[name])):
                        for im in entries:
                            entry=candidates.setdefault(im["source_path"],{"image":im,"matches":[]})
                            entry["matches"].append({"field_value":name,"mode":mode})
                families.update({v["image"]["family"] for v in candidates.values()})
                if candidates:category="name_or_remake_candidate"
                elif previous["candidate_signals"]:category="native_field_peer_only"
                else:category="no_candidate_in_current_audit"
                primary[category]+=1;kinds[str(m["base_kind"])]+=1
                for sig in previous["candidate_signals"]:signals[sig]+=1
                all_rows.append({"item":m,"parent":parent,"baseline_signals":previous["candidate_signals"],
                    "candidates":list(candidates.values()),"classification":category,"selected_source":None,"native_binding_verified":False})
            require(len(all_rows)==430 and sum(primary.values())==430,"partition")
        require(sha(source)==BASELINE,"immutable source")
    result={"schema":"acnh-final-thumbnail-gaps-v1","source_sha256":BASELINE,
        "mapped":10748,"missing":430,"npc_missing":baseline["missing_npcs"],
        "kind_counts":dict(kinds.most_common()),"classification":dict(primary.most_common()),
        "prior_signal_counts":dict(signals.most_common()),"candidate_family_item_counts":dict(families.most_common()),
        "native_fields":sorted(cols),"resolved":0,"native_binding_verified":False,"records":all_rows}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k not in ("records","npc_missing","native_fields")},ensure_ascii=True))
if __name__=="__main__":main()
