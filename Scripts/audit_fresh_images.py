#!/usr/bin/env python3
"""Cold-decode all archived image sources in deterministic shards; compare historical evidence."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from PIL import Image
from resource_upgrade_images import process, fingerprint, source_list, checked_png
from resource_upgrade_legacy_images import candidates, PREFIX
from resource_upgrade_inventory import category
from import_converted_resources import REPORT_PREFIXES

ORIGINAL="eccd218726a0be44fdd309a2f008af696d431cce"
CONVERTED="c8f2d1df84e4f0da0d260b997e7c1012fa34bceb"
TOTAL=32626
def git(*args,data=None):
    return subprocess.check_output(["git",*args],input=data)
def read_manifest(pin,name):
    return json.loads(git("show",pin+":resource-manifests/"+name+"-3.0.3.json"))
def restore(pin,paths):
    if paths:
        git("--literal-pathspecs","restore","--source="+pin,"--worktree",
            "--pathspec-from-file=-","--pathspec-file-nul",data=b"".join(p.encode()+b"\0" for p in paths))
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def universe(m):
    return sorted(p for p in m["files"] if p.startswith(PREFIX) and (category(p[len(PREFIX):]) or "").startswith("image:"))
def history(converted):
    paths=sorted(p for p in converted["files"] if p.startswith(REPORT_PREFIXES) and p.endswith(".json"))
    restore(CONVERTED,paths)
    result=defaultdict(list)
    for path in paths:
        if digest(Path(path))!=converted["files"][path]["sha256"]:raise ValueError("historical report digest "+path)
        for row in candidates(json.loads(Path(path).read_bytes())):
            png=row["png_path"]
            if png in converted["files"] and row["png_sha256"]==converted["files"][png]["sha256"]:
                result[row["source"]].append({**row,"evidence_path":path})
    return result
def pixel(p):
    with Image.open(p) as im:
        im=im.convert("RGBA")
        return (im.size,hashlib.sha256(im.tobytes()).hexdigest())
def decode(a):
    original=read_manifest(ORIGINAL,"original")
    converted=read_manifest(CONVERTED,"converted")
    all_paths=universe(original)
    if len(all_paths)!=TOTAL or not original["complete"] or not converted["complete"]:raise ValueError("archive incomplete")
    if not 0<=a.shard<a.shards:raise ValueError("invalid shard")
    paths=all_paths[a.shard::a.shards]
    evidence=history(converted)
    restore(ORIGINAL,paths)
    root=Path(PREFIX).resolve()
    records=source_list(root)
    if {PREFIX+r[1] for r in records}!=set(paths):raise ValueError("shard path coverage mismatch")
    a.output.mkdir(parents=True,exist_ok=False)
    key,tool=fingerprint(a.wimgt.resolve())
    rows=[]
    with tempfile.TemporaryDirectory() as tmp:
        cache=Path(tmp)/"cache"
        out=Path(tmp)/"images"
        for rec in records:
            path=PREFIX+rec[1]
            try:
                if digest(rec[0])!=original["files"][path]["sha256"]:raise ValueError("source SHA256 mismatch")
                r=process(rec,a.wimgt.resolve(),cache/key,out)
                matches=[v for v in evidence[path] if v["source_sha256"]==r["source_sha256"] and v["native_name"]==r["native_name"]]
                # Historic BNTX hashes, when recorded, must also agree.
                matches=[v for v in matches if not v.get("bntx_sha256") or v["bntx_sha256"]==r["bntx_sha256"]]
                fresh=out/r["output"]
                r["pixel_rgba_sha256"]=pixel(fresh)[1]
                r["historical_paths"]=sorted({v["png_path"] for v in matches})
                exact=[v for v in matches if v["png_sha256"]==r["png"]["sha256"]]
                if exact:
                    r["comparison"]="byte_equal"
                elif not matches:
                    r["comparison"]="no_exact_historical_evidence"
                else:
                    pngs=sorted({v["png_path"] for v in matches})
                    restore(CONVERTED,pngs)
                    comparisons=[]
                    for p in pngs:
                        checked=checked_png(Path(p))
                        if checked["sha256"]!=converted["files"][p]["sha256"]:raise ValueError("historical PNG mismatch "+p)
                        comparisons.append(pixel(Path(p))==pixel(fresh))
                        Path(p).unlink()
                    r["comparison"]="pixel_equal" if all(comparisons) else "pixel_difference"
                # Preserve fresh output for unmatched/different images, not only its hash.
                if r["comparison"] in ("pixel_difference","no_exact_historical_evidence"):
                    dst=a.output/"review-images"/r["output"]
                    dst.parent.mkdir(parents=True,exist_ok=True)
                    dst.write_bytes(fresh.read_bytes())
            except Exception as ex:
                r={"source":rec[1],"status":"failed","error":str(ex)[:700],"comparison":"failed"}
            rows.append(r)
    report={"schema":"acnh-fresh-image-shard-v1","original":ORIGINAL,"converted":CONVERTED,"shard":a.shard,
            "shards":a.shards,"tool_fingerprint":key,"tool_evidence":tool,"expected":len(paths),
            "counts":dict(Counter(r["comparison"] for r in rows)),"results":rows}
    (a.output/"report.json").write_text(json.dumps(report,ensure_ascii=False,separators=(",",":"))+"\n",encoding="utf-8")
    print(json.dumps({k:v for k,v in report.items() if k not in ("results","tool_evidence")}))
def aggregate(a):
    paths=universe(read_manifest(ORIGINAL,"original"))
    all_rows={}
    seen=set()
    fingerprints=set()
    for p in sorted(a.reports.glob("*/report.json")):
        m=json.loads(p.read_text("utf-8"))
        if (m["original"],m["converted"],m["shards"])!=(ORIGINAL,CONVERTED,a.shards) or m["shard"] in seen:raise ValueError("mixed or duplicate shard")
        seen.add(m["shard"])
        fingerprints.add(m["tool_fingerprint"])
        expected=set(paths[m["shard"]::a.shards])
        actual={PREFIX+r["source"] for r in m["results"]}
        if expected!=actual or len(actual)!=len(m["results"]) or len(actual)!=m["expected"]:raise ValueError("shard coverage")
        all_rows.update((PREFIX+r["source"],r) for r in m["results"])
    if seen!=set(range(a.shards)) or set(all_rows)!=set(paths):raise ValueError("missing shards")
    counts=dict(Counter(r["comparison"] for r in all_rows.values()))
    complete=not counts.get("failed",0) and len(paths)==TOTAL
    equivalent=complete and not counts.get("pixel_difference",0) and not counts.get("no_exact_historical_evidence",0)
    result={"schema":"acnh-fresh-image-audit-v1","original":ORIGINAL,"converted":CONVERTED,
            "total":len(paths),"counts":counts,"tool_fingerprints":sorted(fingerprints),"fresh_decode_complete":complete,
            "historical_pixel_equivalent":equivalent,"merge_gate":equivalent,"results":all_rows}
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/"fresh-image-audit.json").write_text(json.dumps(result,ensure_ascii=False,separators=(",",":"))+"\n",encoding="utf-8")
    print(json.dumps({k:v for k,v in result.items() if k!="results"}))
    return 0 if equivalent else 1
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--shards",type=int,default=32)
    p.add_argument("--shard",type=int)
    p.add_argument("--wimgt",type=Path)
    p.add_argument("--reports",type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    if a.reports:return aggregate(a)
    if a.shard is None or a.wimgt is None:p.error("provide shard and decoder")
    decode(a)
    return 0
if __name__=="__main__":raise SystemExit(main())
