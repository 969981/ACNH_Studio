#!/usr/bin/env python3
"""Cross-audit photo asset candidates with verified native decode and historical blob evidence."""
import argparse
from collections import Counter,defaultdict
from contextlib import closing
import json
from pathlib import Path
import tempfile
from catalog_api import Catalog,prepare_database,sha
from benchmark_catalog_queries import require
from audit_catalog_thumbnail_gaps import ITEMS,rows

def main():
    p=argparse.ArgumentParser();p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    with tempfile.TemporaryDirectory() as td:
        source=prepare_database(Path(td));digest=sha(source);catalog=Catalog(source)
        with closing(catalog.connect()) as db:
            mapped={r["item_id"] for r in rows(db,ITEMS)}
            parents=rows(db,"SELECT item_id,internal_name,model_name,body_count,fabric_count,remake_id FROM variant_variant_parent WHERE kind_label='Bromide' ORDER BY item_id")
            require(len(parents)==479 and sum(r["body_count"] for r in parents)==3832,"photo parent domain")
            require(all(r["item_id"] not in mapped for r in parents),"photo baseline changed")
            refs=defaultdict(list)
            for r in rows(db,"SELECT item_id,role,path,git_blob_sha1 FROM variant_photo_item_asset_candidate ORDER BY item_id,role,path"):
                refs[r["item_id"]].append(r)
            require(sum(map(len,refs.values()))==4311,"photo reference count")
            historical=defaultdict(list)
            for r in rows(db,"SELECT h.png_path,h.png_git_blob,h.png_sha256 AS historical_sha256,f.source_path,f.native_name,f.png_sha256,f.canonical_png_path,f.pixel_rgba_sha256 FROM historical_image_evidence h JOIN fresh_image_source f USING(source_path) ORDER BY h.png_path,f.source_path"):
                historical[(r["png_path"],r["png_git_blob"])].append(r)
            native=defaultdict(list);by_path={}
            for r in rows(db,"SELECT f.source_path,f.native_name,f.png_sha256,f.canonical_png_path,f.pixel_rgba_sha256,o.git_blob FROM fresh_image_source f JOIN original_image_source o ON o.path=f.source_path ORDER BY f.source_path"):
                native[r["native_name"]].append(r);by_path[r["source_path"]]=r
            require(len(by_path)==32626,"fresh decode coverage")
            coverage=rows(db,"SELECT item_id,body_index,png_count,distinct_blob_count FROM variant_photo_png_selector_coverage ORDER BY item_id,body_index")
            require(len(coverage)==3832,"photo selector coverage")
            cover={(r["item_id"],r["body_index"]):r for r in coverage}
            stats=Counter();slots=[];parent_stats=[]
            for parent in parents:
                item=parent["item_id"]
                stems={s for s in (parent["internal_name"],parent["model_name"]) if s}
                layout=[dict(ref,decoded=by_path.get(ref["path"])) for ref in refs[item] if ref["role"]=="base_layout"]
                for ref in layout:
                    ref["exact_source_blob"]=bool(ref["decoded"] and ref["decoded"]["git_blob"]==ref["git_blob_sha1"])
                status=Counter()
                for body in range(parent["body_count"]):
                    suffix=f"_Remake_{body}_0"
                    expected={stem+suffix for stem in stems}
                    selected=[r for r in refs[item] if r["role"]=="variant_png_candidate" and r["path"].endswith(suffix+".png")]
                    require(len(selected)==cover[item,body]["png_count"],"historical selector reference drift")
                    # Historical reference requires both the exact path and Git blob; then compare fresh PNG bytes.
                    matches={}
                    for ref in selected:
                        for im in historical[(ref["path"],ref["git_blob_sha1"])]:
                            if im["png_sha256"]==im["historical_sha256"]:
                                matches[(im["source_path"],im["canonical_png_path"])]=im
                    name_hits={r["source_path"]:r for name in expected for r in native.get(name,[])}
                    hashes={r["png_sha256"] for r in matches.values()}
                    names_hashes={r["png_sha256"] for r in name_hits.values()}
                    if len(hashes)==1 and any(r["native_name"] in expected for r in matches.values()):
                        state="historical_blob_and_fresh_png_and_expected_name"
                    elif hashes:state="historical_fresh_png_candidate_multiple_or_name_unresolved"
                    elif len(names_hashes)==1:state="fresh_expected_name_candidate_only"
                    elif names_hashes:state="ambiguous_fresh_expected_name"
                    elif selected:state="historical_reference_without_fresh_match"
                    else:state="no_selector_image_candidate"
                    status[state]+=1;stats[state]+=1
                    slots.append({"item_id":item,"body_index":body,"expected_names":sorted(expected),
                        "historical_refs":selected,"historical_fresh_matches":list(matches.values()),
                        "fresh_name_candidates":list(name_hits.values()),"status":state,
                        "runtime_selector_binding_verified":False,"wall_state_image_verified":False})
                parent_stats.append({"parent":parent,"base_layout_evidence":layout,"slot_status":dict(status)})
            require(len(slots)==3832,"full photo selector scope")
            strong="historical_blob_and_fresh_png_and_expected_name"
            # The exact native-name gap audit excludes NPC-family sources; replicate its scope.
            names_index={k:[r for r in v if not any(part in ("NpcIcon","NpcBromide") for part in r["source_path"].split("/"))] for k,v in native.items()}
            fields=rows(db,"SELECT m.item_id,m.internal_name,m.base_kind,n.ResName FROM item_metadata m JOIN native_item_fields n USING(item_id) ORDER BY m.item_id")
            exact_candidates=[];candidate_stats=Counter()
            for row in fields:
                if row["item_id"] in mapped:continue
                hits={r["source_path"]:r for k in {row["internal_name"],row["ResName"]} if k for r in names_index.get(str(k),[])}
                if not hits:continue
                images=list(hits.values());distinct=len({r["png_sha256"] for r in images})
                state="single_source" if len(images)==1 else "multiple_sources_same_png" if distinct==1 else "multiple_distinct_png"
                candidate_stats[state]+=1
                exact_candidates.append({"item":row,"status":state,"images":images,"native_binding_verified":False})
            require(len(exact_candidates)==1103,"exact-name candidate baseline")
            report={"schema":"acnh-photo-icon-provenance-v1","source_sha256":digest,
                "upstream_variant_research_commit":"ac264ca1c97453b61383a0b28cad2bc061090c0f",
                "photo_parents":len(parents),"photo_selector_slots":len(slots),"photo_status":dict(stats),
                "photo_parents_all_strong_static_evidence":sum(x["slot_status"].get(strong,0)==x["parent"]["body_count"] for x in parent_stats),
                "exact_name_items":len(exact_candidates),"exact_name_status":dict(candidate_stats),
                "parent_evidence":parent_stats,"photo_slot_evidence":slots,"exact_name_candidates":exact_candidates,
                "scope":"static provenance audit only; no automatic item binding, wall-state thumbnail or runtime SKU approval"}
        require(sha(source)==digest,"release database changed")
        a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n","utf-8")
        print(json.dumps({k:v for k,v in report.items() if k not in ("parent_evidence","photo_slot_evidence","exact_name_candidates")},ensure_ascii=True))
if __name__=="__main__":main()
