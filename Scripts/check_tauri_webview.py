"""Launch the compiled debug desktop, require a real WebView IPC result, and enforce timeout."""
import os
import json
import hashlib
import tempfile
from collections import defaultdict
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
def preview_fixture():
    # Build independent evidence from the pinned catalog; use actual committed PNG
    # bytes, not fabricated test pixels. Sparse checkout may omit the image files.
    from build_static_preview_evidence import photo_candidate, unique_candidate, safe_path
    with tempfile.TemporaryDirectory() as td:
        report=Path(td)/"audit.json"
        subprocess.run([sys.executable,str(ROOT/"Scripts/audit_photo_icon_provenance.py"),
                        "--output",str(report)],cwd=ROOT,check=True)
        audit=json.loads(report.read_text("utf-8"))
        def run(script,*args):
            subprocess.run([sys.executable,str(ROOT/"Scripts"/script),*map(str,args)],cwd=ROOT,check=True)
        baseline=Path(td)/"baseline.json";pairs=Path(td)/"pairs.json";gaps=Path(td)/"gaps.json";outfits=Path(td)/"outfits.json"
        run("audit_catalog_thumbnail_gaps.py","--output",baseline)
        run("audit_clothing_texture_pairs.py","--audit",report,"--output",pairs)
        run("audit_final_thumbnail_gaps.py","--baseline",baseline,"--photos",report,"--pairs",pairs,"--output",gaps)
        run("audit_final_ftr_npc_outfits.py","--gaps",gaps,"--output",outfits)
        remake_records=json.loads(outfits.read_text("utf-8"))["ftr_records"]
    photos=defaultdict(list)
    unique={}
    for slot in audit["photo_slot_evidence"]:
        im,_=photo_candidate(slot)
        if im:
            alternatives=[v.get("png_path") for v in slot["historical_fresh_matches"]
                          if v.get("png_sha256")==im["png_sha256"]]
            photos[slot["item_id"]].append((slot["body_index"],im,alternatives))
    for row in audit["exact_name_candidates"]:
        im,_=unique_candidate(row)
        if im:unique[row["item"]["item_id"]]=im
    def read_verified(im,alternatives):
        digest=im["png_sha256"]
        for path in [im["canonical_png_path"],*alternatives]:
            if not safe_path(path):continue
            local=ROOT/path
            if local.is_file():data=local.read_bytes()
            else:
                result=subprocess.run(["git","show","HEAD:"+path],cwd=ROOT,
                                      stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
                if result.returncode:continue
                data=result.stdout
            if data.startswith(b"\x89PNG\r\n\x1a\n") and hashlib.sha256(data).hexdigest()==digest:
                return data
        return None
    def publish(im,data):
        path=im["canonical_png_path"]
        if not safe_path(path) or not path.startswith(("assets/images/","derived/studio/3.0.3/")):
            raise RuntimeError("unexpected canonical preview path")
        target=ROOT/path
        if target.exists():
            if hashlib.sha256(target.read_bytes()).hexdigest()!=im["png_sha256"]:
                raise RuntimeError("existing preview bytes differ")
        else:
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(data)
    photo_id=None
    for item,slots in sorted(photos.items()):
        if item in unique or len(slots)!=8:continue
        slots.sort()
        chosen=[(im,read_verified(im,alternatives)) for _,im,alternatives in (slots[0],slots[7])]
        if all(data is not None for _,data in chosen):
            for im,data in chosen:publish(im,data)
            photo_id=item
            break
    unique_id=None
    for item,im in sorted(unique.items()):
        if item in photos:continue
        data=read_verified(im,[])
        if data is not None:
            publish(im,data);unique_id=item;break
    ambiguous_id=None
    for row in sorted(audit["exact_name_candidates"],key=lambda r:r["item"]["item_id"]):
        if row["status"]!="multiple_distinct_png":continue
        images=row["images"]
        if len(images)!=2:continue
        families={Path(im["source_path"]).name.split("_",2)[1] for im in images}
        if families!={"FtrIcon","ClosetIcon"}:continue
        chosen=[(im,read_verified(im,[])) for im in images]
        if all(data is not None for _,data in chosen):
            for im,data in chosen:publish(im,data)
            ambiguous_id=row["item"]["item_id"]
            break
    if ambiguous_id is None:
        raise RuntimeError("no committed digest-verified dual-family PNG pair")
    if photo_id is None or unique_id is None:
        raise RuntimeError("no committed, digest-verified photo/unique fixture bytes available")
    remake_id=None
    for row in sorted(remake_records,key=lambda r:r["item"]["item_id"]):
        if row["classification"]!="single_remake_0_0_candidate":continue
        selected=[v for v in row["candidates"] if v["remake_body"]==0 and v["remake_fabric"]==0]
        if len(selected)!=1:continue
        candidate=selected[0]
        im=candidate["image"]
        data=read_verified(im,[h["png_path"] for h in candidate["historical_exact_png"]])
        if data is not None:
            publish(im,data);remake_id=row["item"]["item_id"];break
    if remake_id is None:raise RuntimeError("no committed digest-verified remake-zero PNG")
    outfit_manifest=ROOT/"derived/studio/3.0.3/npc-outfit-media-v2/manifest.json"
    data=outfit_manifest.read_bytes()
    if hashlib.sha256(data).hexdigest()!="978c78fc296a24cf6e19776829396a8d8f666ccfaa3e1d2d2f425c929a4053e8":raise RuntimeError("outfit sidecar manifest mismatch")
    outfit=next(r for r in json.loads(data)["records"] if r["geometry_kind"]=="native_form_composite")
    if hashlib.sha256((ROOT/outfit["path"]).read_bytes()).hexdigest()!=outfit["sha256"]:raise RuntimeError("outfit fixture mismatch")
    fixture={"photo_id":photo_id,"unique_id":unique_id,"ambiguous_id":ambiguous_id,"remake_id":remake_id,"outfit_id":outfit["item_id"]}
    if os.environ.get("ACNH_STUDIO_FULL_MODEL_SMOKE")=="1":
        fixture["outfit_models"]=[{k:r[k] for k in ("item_id","geometry_kind","source_glb_sha256")} for r in json.loads(data)["records"]]
        if len(fixture["outfit_models"])!=165:raise RuntimeError("full model fixture scope")
    if os.environ.get("ACNH_REQUIRE_NPC_PHOTOS")=="1":
        base=ROOT/"derived/studio/3.0.3/npc-photo-media-v1"
        raw=(base/"manifest.json").read_bytes()
        if hashlib.sha256(raw).hexdigest()!="08f87d945049dae0a6d81e7a998e4cc681202064ba2df7afb98a5365d0b1825a":
            raise RuntimeError("NPC photo manifest digest")
        rows=json.loads(raw)["records"]
        if len(rows)!=7 or len({r["photo_item_id"] for r in rows})!=6:
            raise RuntimeError("NPC photo fixture partition")
        for r in rows:
            if hashlib.sha256((base/r["path"]).read_bytes()).hexdigest()!=r["sha256"]:
                raise RuntimeError("NPC photo fixture digest")
        fixture["npc_photos"]=rows
    if os.environ.get("ACNH_REQUIRE_GENERAL_MODELS")=="1":
        raw=(ROOT/"derived/studio/3.0.3/model-media-v1/manifest.json").read_bytes()
        if hashlib.sha256(raw).hexdigest()!="39f6548196093822ee5878e1110cd8891ce275a61d273ead5a8165092870f90f":
            raise RuntimeError("general model manifest digest")
        rows=json.loads(raw)["records"]
        if len(rows)!=119 or sum(r["scope"]=="remaining_gap" for r in rows)!=113:
            raise RuntimeError("general model fixture partition")
        for r in rows:
            for key,digest in (("path","sha256"),("model_path","source_glb_sha256")):
                if hashlib.sha256((ROOT/r[key]).read_bytes()).hexdigest()!=r[digest]:
                    raise RuntimeError("general model fixture digest")
        fixture["general_models"]=[{**r,"geometry_kind":"verified_textured_archive"} for r in rows]
    if os.environ.get("ACNH_REQUIRE_BRIDGE_VARIANTS")=="1":
        p=ROOT/"derived/studio/3.0.3/bridge-variants-v1/bridge-variants.json"
        raw=p.read_bytes()
        if hashlib.sha256(raw).hexdigest()!="c31581392da829cf33a232d00425ac6759690f081ce32adaab399f109cc7d8fc":raise RuntimeError("bridge index digest")
        groups=json.loads(raw)["groups"]
        if len(groups)!=8 or sum(len(g["variants"]) for g in groups)!=48:raise RuntimeError("bridge fixture partition")
        fixture["bridge_groups"]=groups
    print("STATIC_PREVIEW_SMOKE_FIXTURE",json.dumps(fixture),flush=True)
    return fixture

def main():
    exe=ROOT/"apps/studio/src-tauri/target/debug"/("acnh-studio.exe" if os.name=="nt" else "acnh-studio")
    assert exe.is_file(), f"desktop binary missing: {exe}"
    env=dict(os.environ,ACNH_STUDIO_SMOKE_ROOT=str(ROOT),RUST_BACKTRACE="1")
    import tempfile
    fixture=preview_fixture()
    command=[str(exe)]
    if sys.platform.startswith("linux"):
        command=["xvfb-run","-a",*command]
    try:
        with tempfile.TemporaryDirectory(prefix="acnh-studio-smoke-") as folder:
            from pathlib import Path
            path=Path(folder)/"fixture.json"
            path.write_text(json.dumps(fixture),encoding="utf-8")
            env["ACNH_STUDIO_STATIC_PREVIEW_FIXTURE_FILE"]=str(path)
            result=subprocess.run(command,cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=600 if os.environ.get("ACNH_STUDIO_FULL_MODEL_SMOKE")=="1" else 210,encoding="utf-8",errors="replace")
    except subprocess.TimeoutExpired as e:
        print(e.stdout or "",flush=True)
        raise RuntimeError("desktop IPC smoke test timed out")
    print(result.stdout)
    if result.returncode!=0 or "ACNH_STUDIO_WEBVIEW_SMOKE PASS" not in result.stdout or "ACNH_STUDIO_WEBVIEW_SMOKE FAIL" in result.stdout:
        raise RuntimeError(f"desktop IPC smoke test failed (exit {result.returncode})")
if __name__=="__main__":main()
