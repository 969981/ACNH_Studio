#!/usr/bin/env python3
"""Classify all ambiguous candidates without selecting or promoting any texture."""
import argparse
from collections import Counter
import json
from pathlib import Path
from build_static_preview_evidence import BASELINE, digest, require, safe_path

def classify(report):
    require(report["source_sha256"]==BASELINE,"pinned catalog required")
    require(report["schema"]=="acnh-photo-icon-provenance-v1","audit schema")
    candidates=[r for r in report["exact_name_candidates"] if r["status"]=="multiple_distinct_png"]
    require(len(candidates)==606,"ambiguous scope")
    require(len({r["item"]["item_id"] for r in candidates})==606,"duplicate item")
    out=[];stats=Counter();families=Counter();kinds=Counter()
    for row in sorted(candidates,key=lambda r:r["item"]["item_id"]):
        require(row["native_binding_verified"] is False,"unexpected promotion")
        item=row["item"]; images=row["images"]
        require(len({im["png_sha256"] for im in images})>1,"distinct PNG scope")
        require(len({im["source_path"] for im in images})==len(images),"duplicate source")
        details=[]
        for im in sorted(images,key=lambda im:im["source_path"]):
            require(safe_path(im["source_path"]) and safe_path(im["canonical_png_path"]),"invalid source path")
            require(digest(im["png_sha256"]) and digest(im["pixel_rgba_sha256"]),"invalid digest")
            parts=im["source_path"].split("/")
            # Keep actual directory path, no inferred native asset role.
            family="/".join(parts[:-1])
            match=[k for k in ("internal_name","ResName") if item.get(k)==im["native_name"]]
            require(bool(match),"not exact native name")
            families[family]+=1
            details.append({**im,"source_directory":family,"exact_name_fields":match})
        pixel_count=len({im["pixel_rgba_sha256"] for im in images})
        directories=len({im["source_directory"] for im in details})
        names=len({im["native_name"] for im in images})
        pixel_class="equal_rgba_digest" if pixel_count==1 else "distinct_rgba_digest"
        source_class="same_directory" if directories==1 else "multiple_directories"
        name_class="same_native_name" if names==1 else "multiple_native_names"
        stats[pixel_class]+=1;stats[source_class]+=1;stats[name_class]+=1
        kinds[str(item.get("base_kind"))]+=1
        out.append({"item":item,"source_count":len(images),"distinct_png":len({im["png_sha256"] for im in images}),
                    "distinct_rgba_digest":pixel_count,"directory_count":directories,"native_name_count":names,
                    "pixel_class":pixel_class,"source_class":source_class,"name_class":name_class,
                    "candidates":details,"selected_source":None,"native_binding_verified":False})
    require(sum(stats[k] for k in ("equal_rgba_digest","distinct_rgba_digest"))==606,"pixel partition")
    require(sum(stats[k] for k in ("same_directory","multiple_directories"))==606,"directory partition")
    require(sum(stats[k] for k in ("same_native_name","multiple_native_names"))==606,"name partition")
    return {"schema":"acnh-ambiguous-texture-sources-v1","source_sha256":BASELINE,"items":len(out),
            "candidate_sources":sum(r["source_count"] for r in out),"classification":dict(stats),
            "source_directories":dict(families.most_common()),"item_kinds":dict(kinds.most_common()),
            "resolved":0,"native_binding_verified":False,"records":out}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--audit",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    result=classify(json.loads(a.audit.read_text("utf-8")))
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k not in ("records","source_directories")},ensure_ascii=True))

if __name__=="__main__":main()
