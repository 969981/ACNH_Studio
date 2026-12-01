#!/usr/bin/env python3
"""Resolve and decode original common fabric models, with per-source provenance."""
import argparse, concurrent.futures, hashlib, json, re, shutil, tempfile, urllib.request
from pathlib import Path
from acnh303_babybed_texture_export import extract,convert
PIN="08e203a20befe5536ffc723b33e38b342b5f5b58"
DECODER={"release":"nightly-20261127","archive_sha256":"89de9cfebd199cdf2581cc363b5535fbf47b9e6762faae9221f77280516d2be8"}
NCA="e10617820db06889e1638499478da0de_NCA/1"
BASE=f"https://raw.githubusercontent.com/969981/ACNH_Resources/{PIN}/{NCA}/"
LIMIT=32*1024*1024
def sha(b):return hashlib.sha256(b).hexdigest()
def fetch(rel,path):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(BASE+rel,timeout=45) as f:b=f.read(LIMIT+1)
            if len(b)>LIMIT:raise ValueError("source exceeds limit")
            path.write_bytes(b)
            return b
        except Exception:
            if attempt==2:raise
def audit(pattern,out,wimgt):
    i=pattern["pattern_id"];name=pattern["resource_name"]
    if not re.fullmatch(r"FtrCmnFabric[A-Za-z0-9_]+",name):raise ValueError("unexpected resource identity")
    rel=f"Model/{name}.Nin_NX_NVN.zs"
    rec={"pattern_id":i,"resource_name":name,"source_path":f"{NCA}/{rel}","textures":[],"status":"failed","preview":None}
    try:
        with tempfile.TemporaryDirectory() as d:
            work=Path(d);src=work/Path(rel).name
            raw=fetch(rel,src)
            rec.update(source_sha256=sha(raw),source_bytes=len(raw),source_git_blob=hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest())
            _,embedded=extract(src,rel)
            if not embedded:raise ValueError("no validated BNTX container")
            target=out/f"{i:03d}";target.mkdir(parents=True,exist_ok=True)
            for j,bn in enumerate(embedded):
                native=bn["native_textures"]
                with tempfile.TemporaryDirectory() as t:
                    decoded=convert(wimgt,bn["bntx_bytes"],Path(t),180)
                    if len(decoded)!=len(native):raise ValueError("BRTI / PNG count mismatch")
                    entry={"member":bn["member"],"embedded_offset":bn["embedded_offset"],"bntx_sha256":sha(bn["bntx_bytes"]),"native":native,"pngs":[]}
                    # The pinned converter's indexed output follows BRTI pointer order.
                    # Use index binding only for complete contiguous numbered output.
                    numbered=[re.fullmatch(r"decoded\.img([0-9]{3})\.png",p.name) for p,_,_ in decoded]
                    index_bound=all(numbered) and [int(m[1]) for m in numbered]==list(range(len(native)))
                    for k,(png,raster,meta) in enumerate(decoded):
                        dest=target/f"bntx_{j:02d}_texture_{k:03d}.png";shutil.copyfile(png,dest)
                        if sha(dest.read_bytes())!=meta["sha256"]:raise ValueError("PNG post-copy digest mismatch")
                        match=[n for n in native if n["name"]==png.stem]
                        bound=match[0] if len(match)==1 else (native[k] if index_bound else native[0] if len(native)==1 else None)
                        if bound and (bound["width"]!=meta["width"] or bound["height"]!=meta["height"]):bound=None
                        entry["pngs"].append({"path":dest.relative_to(out).as_posix(),"sha256":meta["sha256"],"width":meta["width"],"height":meta["height"],"decoder_name":png.name,"native_name":bound["name"] if bound else None,"binding":("pinned_decoder_index" if index_bound else "exact_name_or_single_texture") if bound else "unresolved"})
                    rec["textures"].append(entry)
            # Only a single source texture with an unambiguous BRTI association is
            # proposed as a raw texture preview; not a rendered furniture material.
            pngs=[p for b in rec["textures"] for p in b["pngs"]]
            if len(pngs)==1 and pngs[0]["native_name"]:rec["preview"]=pngs[0]
            rec["status"]="decoded"
    except Exception as e:rec["error"]=f"{type(e).__name__}: {e}"
    return rec
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--out",type=Path,required=True);p.add_argument("--wimgt",type=Path,required=True);a=p.parse_args()
    data=json.loads(Path("crates/catalog-core/data/common_remake.json").read_text(encoding="utf-8"))
    patterns=data["patterns"];assert [r["pattern_id"] for r in patterns]==list(range(220))
    a.out.mkdir(parents=True,exist_ok=False)
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        rows=list(pool.map(lambda r:audit(r,a.out,a.wimgt.resolve()),patterns))
    report={"source_commit":PIN,"decoder":DECODER,"pattern_count":len(rows),"decoded":sum(r["status"]=="decoded" for r in rows),"single_texture_preview":sum(r["preview"] is not None for r in rows),"png_count":sum(len(b["pngs"]) for r in rows for b in r["textures"]),"runtime_verified":False,"material_render_verified":False,"rows":rows}
    (a.out/"common-fabric-texture-audit.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({k:v for k,v in report.items() if k!="rows"}))
    for r in rows:
        if r["status"]!="decoded":print(r["pattern_id"],r.get("error"))
    if report["decoded"]!=220:raise SystemExit(1)
if __name__=="__main__":main()
