#!/usr/bin/env python3
"""Audit clothing texture pairs against original container and decoded metadata."""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
import json
from pathlib import Path, PurePosixPath
import re
import tempfile
from catalog_api import Catalog, prepare_database, sha
from benchmark_catalog_queries import require
from audit_catalog_thumbnail_gaps import rows

BASELINE="dc8920277a6a7b5435afe66800f7e3dedfd711bb597c23921b189f85ab7017cb"
FIELDS=("ResName","ItemShareTextureUniqueID","ClothGroup","ItemMenu","RemakeID")
def family(path,name):
    # Native decoder previously validated Layout_<family>_<native_name>.
    # Capture family from exact native-name suffix, not item category inference.
    filename=PurePosixPath(path).name
    suffix="_"+name+".Nin_NX_NVN.zs"
    if filename.startswith("Layout_") and filename.endswith(suffix):
        return filename[len("Layout_"):-len(suffix)]
    return None

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--audit",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    report=json.loads(a.audit.read_text("utf-8"))
    require(report["schema"]=="acnh-photo-icon-provenance-v1" and report["source_sha256"]==BASELINE,"pinned audit")
    ambiguous=[r for r in report["exact_name_candidates"] if r["status"]=="multiple_distinct_png"]
    require(len(ambiguous)==606 and len({r["item"]["item_id"] for r in ambiguous})==606,"ambiguous domain")
    records=[];patterns=Counter();dimensions=Counter();native_fields=Counter();field_values=defaultdict(Counter)
    comparison=Counter();record_keys=Counter();examples={}
    with tempfile.TemporaryDirectory() as td:
        source=prepare_database(Path(td));require(sha(source)==BASELINE,"source identity")
        with closing(Catalog(source).connect()) as db:
            columns={r[1] for r in db.execute("PRAGMA table_info(native_item_fields)")}
            available=[f for f in FIELDS if f in columns]
            controls=Counter()
            for im in rows(db,"SELECT f.source_path,f.native_name FROM fresh_variant_image_link l JOIN fresh_image_source f USING(source_path)"):
                controls[str(family(im["source_path"],im["native_name"]))]+=1
            for row in sorted(ambiguous,key=lambda r:r["item"]["item_id"]):
                require(row["native_binding_verified"] is False and len(row["images"])==2,"pair scope")
                item=row["item"];key=item["item_id"]
                native=rows(db,"SELECT "+",".join('"'+f+'"' for f in available)+" FROM native_item_fields WHERE item_id=?",(key,))[0] if available else {}
                for k,v in native.items():
                    if v is not None:native_fields[k]+=1
                    if k!="ResName":field_values[k][str(v)]+=1
                pair=[]
                for candidate in sorted(row["images"],key=lambda im:im["source_path"]):
                    path=candidate["source_path"]
                    found=rows(db,"SELECT f.*,o.sha256 AS original_sha256,o.git_blob FROM fresh_image_source f JOIN original_image_source o ON o.path=f.source_path WHERE f.source_path=?",(path,))
                    require(len(found)==1,"source path identity")
                    im=found[0]
                    for k in ("native_name","png_sha256","pixel_rgba_sha256","canonical_png_path"):
                        require(im[k]==candidate[k],"candidate metadata drift "+k)
                    raw=json.loads(im.pop("record_json"))
                    require(isinstance(raw,dict),"decoder record")
                    record_keys.update(raw.keys())
                    im["layout_family"]=family(path,im["native_name"])
                    im["decoder_record"]=raw
                    im["historical"]=rows(db,"SELECT png_path,png_git_blob,png_sha256 FROM historical_image_evidence WHERE source_path=? ORDER BY png_path",(path,))
                    comparison[str(im["comparison"])]+=1
                    pair.append(im)
                require(len({v["png_sha256"] for v in pair})==2 and len({v["pixel_rgba_sha256"] for v in pair})==2,"distinct pixel pair")
                require(pair[0]["native_name"]==pair[1]["native_name"],"native names differ")
                families=tuple(sorted(str(v["layout_family"]) for v in pair))
                size=tuple(sorted(f'{v["width"]}x{v["height"]}' for v in pair))
                pattern=" / ".join(families);patterns[pattern]+=1
                dimensions[" / ".join(size)]+=1
                example_key=str(item["base_kind"])+":"+pattern
                if example_key not in examples:
                    examples[example_key]={"item_id":key,"native_name":pair[0]["native_name"],
                        "sources":[{k:v[k] for k in ("source_path","layout_family","width","height","comparison")} for v in pair]}
                records.append({"item":item,"native_fields":native,"family_pair":families,"dimension_pair":size,
                    "sources":pair,"selected_source":None,"native_binding_verified":False})
        require(sha(source)==BASELINE,"immutable source changed")
    require(len(records)==606 and sum(len(r["sources"]) for r in records)==1212,"reconciliation")
    summary={"schema":"acnh-clothing-texture-pairs-v1","source_sha256":BASELINE,"items":606,"sources":1212,
        "layout_family_pairs":dict(patterns.most_common()),"dimension_pairs":dict(dimensions.most_common()),
        "native_field_presence":dict(native_fields),"native_field_value_counts":{k:len(v) for k,v in field_values.items()},
        "decoder_record_keys":dict(record_keys),"comparison":dict(comparison),
        "control_native_layout_family_counts":dict(controls.most_common()),
        "examples":list(examples.values())[:20],"resolved":0,"native_binding_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps({**summary,"records":records,"native_field_histograms":{k:dict(v) for k,v in field_values.items()}},ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps(summary,ensure_ascii=True))
if __name__=="__main__":main()
