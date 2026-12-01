#!/usr/bin/env python3
"""Compare identical catalog requests on the accepted V1.3 and an indexed scratch copy."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import statistics
import tempfile
import time
from catalog_api import Catalog, prepare_database, RELEASE, sha, LOCALES

INDEXES = {
    "variant_variant_candidate": [("item_id", "body_index", "fabric_index", "variant_key")],
    "cap_item_remake_reference": [("item_id",)],
    "npc_npc_source": [("res_name", "source_table", "source_index")],
    "npc_image_asset": [("res_name", "category", "png_path"), ("png_path", "status", "png_sha256")],
    "fresh_image_source": [("canonical_png_path", "png_sha256")],
    "historical_image_evidence": [("png_path", "source_path", "png_sha256")],
    "recipe": [("output_item_id", "recipe_id")],
    "item_metadata": [("base_kind", "item_id")],
}
PLANS = {
    "variant_item": ("SELECT variant_key,body_index,fabric_index FROM variant_variant_candidate WHERE item_id=? ORDER BY body_index,fabric_index,variant_key", (14735,)),
    "npc_source": ("SELECT source_table,source_index FROM npc_npc_source WHERE res_name=? ORDER BY source_table,source_index", None),
    "recipe_output": ("SELECT recipe_id FROM recipe WHERE output_item_id=? ORDER BY recipe_id", (14735,)),
    "image_digest": ("SELECT png_sha256 FROM fresh_image_source WHERE canonical_png_path=?", None),
}
def require(condition, message):
    if not condition:
        raise ValueError(message)
def encode(value):
    return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode("utf-8")
def percent(values,p):
    values=sorted(values)
    return values[max(0,min(len(values)-1, __import__("math").ceil(len(values)*p)-1))]
def stats(values):
    return {"samples":len(values),"median_ms":round(statistics.median(values),3),
            "p95_ms":round(percent(values,.95),3),"min_ms":round(min(values),3),
            "max_ms":round(max(values),3)}
def run_query(catalog,route,args):
    t=time.perf_counter_ns()
    data=catalog.query(route,{k:[str(v)] for k,v in args.items()})
    return data,(time.perf_counter_ns()-t)/1e6

def install_indexes(path):
    added=[];existing=[]
    start=time.perf_counter()
    with closing(sqlite3.connect(path)) as db:
        for table,groups in INDEXES.items():
            cols={row[1] for row in db.execute(f'PRAGMA table_info("{table}")')}
            require(cols,f"missing table {table}")
            previous=[]
            for row in db.execute(f'PRAGMA index_list("{table}")'):
                if row[4]:continue # partial indexes are not general coverage
                name=row[1].replace('"','""')
                previous.append(tuple(r[2] for r in db.execute(f'PRAGMA index_info("{name}")')))
            for columns in groups:
                require(set(columns)<=cols,f"unknown columns {table}:{columns}")
                if any(p[:len(columns)]==columns for p in previous):
                    existing.append([table,list(columns)]);continue
                name="bench_"+table+"_"+"_".join(columns)
                db.execute(f'CREATE INDEX "{name}" ON "{table}"('+",".join('"'+x+'"' for x in columns)+")")
                previous.append(columns);added.append([name,table,list(columns)])
        db.execute("ANALYZE")
        require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok","indexed copy integrity")
        require(not db.execute("PRAGMA foreign_key_check").fetchone(),"indexed copy FK")
        db.commit()
    return {"added":added,"already_covered":existing,"build_ms":round((time.perf_counter()-start)*1000,2)}

def query_plans(catalog,npc,image):
    result={}
    with closing(catalog.connect()) as db:
        for name,(sql,args) in PLANS.items():
            if name=="npc_source":args=(npc,)
            if name=="image_digest":args=(image,)
            result[name]=[r[3] for r in db.execute("EXPLAIN QUERY PLAN "+sql,args)]
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repeat",type=int,default=7)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    require(3<=args.repeat<=30,"repeat must be 3–30")
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td)
        source=prepare_database(tmp/"source")
        before=sha(source)
        manifest=json.loads((RELEASE/"static-release-manifest.json").read_text("utf-8"))
        require(before==manifest["sqlite_sha256"],"accepted snapshot hash")
        baseline=Catalog(source,page_first=False)
        candidate_path=tmp/"candidate.sqlite3"
        shutil.copyfile(source,candidate_path)
        indexes=install_indexes(candidate_path)
        # This is a scratch-only manifest, never a release artifact or application cache.
        candidate_manifest={**manifest,"sqlite_sha256":sha(candidate_path)}
        scratch_manifest=tmp/"scratch-manifest.json"
        scratch_manifest.write_text(json.dumps(candidate_manifest),"utf-8")
        candidate=Catalog(candidate_path,scratch_manifest,page_first=False)
        with closing(baseline.connect()) as db:
            npc=db.execute("SELECT res_name FROM npc_npc_identity ORDER BY res_name LIMIT 1").fetchone()[0]
            image=db.execute("SELECT canonical_png_path FROM fresh_image_source ORDER BY source_path LIMIT 1").fetchone()[0]
            recipe=db.execute("SELECT recipe_id FROM recipe ORDER BY recipe_id LIMIT 1").fetchone()[0]
            kind=db.execute("SELECT base_kind FROM item_metadata WHERE base_kind IS NOT NULL GROUP BY base_kind ORDER BY count(*) DESC,base_kind LIMIT 1").fetchone()[0]
            other_item=db.execute("SELECT item_id FROM variant_variant_candidate GROUP BY item_id ORDER BY count(*) DESC,item_id LIMIT 1").fetchone()[0]
        cases=[
            ("catalog","/v1/catalog",{}),
            ("first_page","/v1/items",{"limit":50}),
            ("middle_page","/v1/items",{"limit":50,"offset":5000}),
            ("last_page","/v1/items",{"limit":50,"offset":11150}),
            ("chinese_search","/v1/items",{"q":"伞","locale":"CNzh","limit":50}),
            ("english_search","/v1/items",{"q":"chair","locale":"USen","limit":50}),
            ("japanese_search","/v1/items",{"q":"イス","locale":"JPja","limit":50}),
            ("numeric_search","/v1/items",{"q":"14735","limit":50}),
            ("literal_wildcard","/v1/items",{"q":"%_\\","limit":50}),
            ("missing_search","/v1/items",{"q":"not-a-real-item-987xyz"}),
            ("kind_filter","/v1/items",{"kind":kind,"limit":50}),
            ("special_variant","/v1/items/14735",{}),
            ("many_variants",f"/v1/items/{other_item}",{}),
            ("npc_page","/v1/npcs",{"limit":50}),
            ("npc_search","/v1/npcs",{"locale":"JPja","q":"a","limit":50}),
            ("npc_detail",f"/v1/npcs/{npc}",{}),
            ("recipe_page","/v1/recipes",{"limit":50}),
            ("recipe_detail",f"/v1/recipes/{recipe}",{}),
        ]
        cases.extend(("locale_"+locale,"/v1/items",{"locale":locale,"limit":20}) for locale in LOCALES)
        out=[]
        for name,route,params in cases:
            expected=encode(run_query(baseline,route,params)[0])
            require(encode(run_query(candidate,route,params)[0])==expected,"result drift "+name)
            bt=[];ct=[]
            for i in range(args.repeat):
                # Alternate execution order; each query includes opening a new read-only connection.
                for cat,times in ((baseline,bt),(candidate,ct)) if i%2==0 else ((candidate,ct),(baseline,bt)):
                    data,elapsed=run_query(cat,route,params)
                    require(encode(data)==expected,"result drift "+name)
                    times.append(elapsed)
            bstat,cstat=stats(bt),stats(ct)
            out.append({"name":name,"route":route,"params":params,"response_sha256":hashlib.sha256(expected).hexdigest(),
                        "baseline":bstat,"candidate":cstat,
                        "median_speedup":round(bstat["median_ms"]/max(cstat["median_ms"],.001),3)})
        require(sha(source)==before,"accepted database was changed")
        report={"schema":"acnh-catalog-performance-v1","sqlite_version":sqlite3.sqlite_version,
                "source_sha256":before,"scratch_sha256":candidate_manifest["sqlite_sha256"],
                "baseline_bytes":source.stat().st_size,"candidate_bytes":candidate_path.stat().st_size,
                "index_changes":indexes,"cases":len(cases),"repeat_per_case":args.repeat,
                "exact_response_checks":len(cases)*(2*args.repeat+1),
                "baseline_plans":query_plans(baseline,npc,image),"candidate_plans":query_plans(candidate,npc,image),
                "results":out,"scope":"warm filesystem cache; includes per-query connection; excludes startup SHA, decompression, UI, and IPC; scratch index experiment only"}
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n","utf-8")
        print(json.dumps({"schema":report["schema"],"cases":report["cases"],"exact_response_checks":report["exact_response_checks"],
                          "added_indexes":len(indexes["added"]),"baseline_bytes":report["baseline_bytes"],"candidate_bytes":report["candidate_bytes"],
                          "results":[{"name":v["name"],"baseline_median_ms":v["baseline"]["median_ms"],"candidate_median_ms":v["candidate"]["median_ms"],"speedup":v["median_speedup"]} for v in out]},ensure_ascii=False))
if __name__=="__main__":main()
