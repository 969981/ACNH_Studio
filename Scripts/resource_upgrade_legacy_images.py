#!/usr/bin/env python3
"""Reuse historical ROM PNG evidence without claiming current-decoder equivalence."""
import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from resource_upgrade_images import source_list, checked_png, copy_checked, write_json, digest
from resource_upgrade_inventory import sha256
from acnh303_babybed_texture_export import extract

PREFIX = "e10617820db06889e1638499478da0de_NCA/1/"
ITEM_STATUS = {"new_original_rom_icon", "existing_cdn_preserved_native_separately", "existing_identical_png"}


def candidates(report):
    schema = report["schema"]
    if schema == "acnh303_original_rom_item_png_export_v1":
        for r in report["items"]:
            if r["status"] not in ITEM_STATUS or r.get("native_texture_count") != 1:
                continue
            yield {"source":r["source_path"],"source_sha256":r["source_sha256"],
                   "native_name":r["native_brti_name"],"png_sha256":r["native_png_sha256"],
                   "png_path":r.get("output_path") or "assets/images/items/"+r["filename"],
                   "width":r["width"],"height":r["height"],"bntx_sha256":None}
    elif schema in ("acnh303_real_rom_villager_texture_export_v1",
                    "acnh303_original_native_layout_incremental_v1"):
        for r in report.get("results",report.get("entries",[])):
            if r["status"] != "one_original_rom_texture_exported" or not r.get("native_bnti_name_matches_filename"):
                continue
            if r.get("bntx_count")!=1 or r.get("native_texture_count")!=1 or len(r["pngs"])!=1 or len(r["bntx"])!=1:
                continue
            p,b=r["pngs"][0],r["bntx"][0]
            if len(b["native_brti"])!=1 or b["native_brti"][0]["name"]!=p["native_brti_name_at_same_index_candidate"]:
                continue
            yield {"source":r["source"],"source_sha256":r["original_source_sha256"],
                   "native_name":p["native_brti_name_at_same_index_candidate"],"png_sha256":p["sha256"],
                   "png_path":p["output"],"width":p["width"],"height":p["height"],
                   "bntx_sha256":b["bntx_sha256"]}
    else:
        raise ValueError(f"unsupported evidence schema: {schema}")


def gather(repo, reports):
    result=defaultdict(list)
    for path in reports:
        raw=path.read_bytes()
        report_sha = digest(raw)
        for r in candidates(json.loads(raw)):
            if not r["source"].startswith(PREFIX):
                raise ValueError("unexpected baseline source prefix")
            r["source"]=r["source"][len(PREFIX):]
            r["evidence"]=path.relative_to(repo).as_posix()
            r["evidence_sha256"]=report_sha
            result[r["source"]].append(r)
    return result


def verify(repo, rec, rows, output):
    path,rel,name,target=rec
    source_hash=sha256(path)
    matches=[r for r in rows if r["source_sha256"]==source_hash and r["native_name"]==name[:-4]]
    if not matches:
        return {"source":rel,"status":"needs_decode","reason":"no matching historical source hash/name"}
    original, containers=extract(path,rel)
    if digest(original)!=source_hash or len(containers)!=1 or len(containers[0]["native_textures"])!=1:
        raise ValueError("source or single-texture proof failed")
    c=containers[0]
    if c["native_textures"][0]["name"]!=name[:-4]:
        raise ValueError("actual BRTI name mismatch")
    bntx_hash=digest(c["bntx_bytes"])
    valid=[]
    for r in matches:
        if r["bntx_sha256"] and r["bntx_sha256"]!=bntx_hash:
            raise ValueError("historical BNTX hash mismatch")
        png=repo/r["png_path"]
        if not png.resolve().is_relative_to(repo/"assets"/"images"):
            raise ValueError("unsafe historical PNG path")
        if not png.is_file():
            continue
        meta=checked_png(png)
        if any(meta[k]!=r[v] for k,v in (("sha256","png_sha256"),("width","width"),("height","height"))):
            raise ValueError("historical PNG evidence mismatch")
        valid.append((png,meta,r))
    if not valid:
        return {"source":rel,"status":"needs_decode","reason":"historical PNG missing"}
    if len({meta["sha256"] for _,meta,_ in valid})!=1:
        raise ValueError("conflicting historical PNG bytes")
    png,meta,r=valid[0]
    if sha256(path)!=source_hash:
        raise ValueError("source changed during verification")
    if output is not None:
        copy_checked(png,output/target,meta)
    return {"source":rel,"status":"historical_png_reused","output":target,
            "source_sha256":source_hash,"bntx_sha256":bntx_hash,"png":meta,
            "native_name":name[:-4],"historical_evidence":r,
            "current_decoder_equivalence_verified":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--romfs",type=Path,required=True)
    p.add_argument("--out",type=Path)
    p.add_argument("--audit-only",action="store_true",help="Verify sources and PNGs without copying pixels")
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--evidence",type=Path,action="append")
    p.add_argument("--source",action="append")
    a=p.parse_args()
    if (a.out is None) == (not a.audit_only):
        p.error("provide --out or --audit-only, not both")
    repo,root,report=(x.resolve() for x in (a.repo,a.romfs,a.report))
    out=a.out.resolve() if a.out else None
    if any(x.is_relative_to(repo) or x.is_relative_to(root) for x in (out,report) if x is not None) or report.exists():
        p.error("output and new report must be outside original repository and RomFS")
    paths=a.evidence or sorted((repo/"assets/evidence/rom-items").glob("batch-*.json"))+sorted((repo/"assets/evidence/rom-villager").glob("batch-*.json"))+sorted((repo/"assets/evidence/rom-completeness/native-layout-batches").glob("*.json"))
    paths=[(repo/x).resolve() for x in paths]
    if not paths or any(not x.is_relative_to(repo/"assets/evidence") for x in paths):
        p.error("provide evidence within repository evidence directory")
    index=gather(repo,paths)
    all_rows=source_list(root)
    if a.source and not set(a.source).issubset({r[1] for r in all_rows}):
        p.error("unknown selected source")
    rows=[r for r in all_rows if not a.source or r[1] in a.source]
    results=[]
    for rec in rows:
        try:
            results.append(verify(repo,rec,index.get(rec[1],[]),out))
        except Exception as e:
            results.append({"source":rec[1],"status":"failed","error":str(e)[:500]})
    counts=dict(Counter(r["status"] for r in results))
    write_json(report,{"schema":1,"counts":counts,"partial":bool(a.source),
                       "results":results,"audit_only":a.audit_only,"historical_only":True,"current_decoder_equivalence_verified":False})
    print(json.dumps(counts,sort_keys=True))
    return 1 if counts.get("failed",0) else 0


if __name__=="__main__":
    raise SystemExit(main())
