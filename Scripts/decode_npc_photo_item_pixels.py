#!/usr/bin/env python3
"""Decode and prove all original NPC photo-item textures, without promoting icons."""
import argparse,hashlib,json,subprocess,tempfile
from pathlib import Path
from collections import Counter,defaultdict
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,valid_bntx_slices,parse_bntx
from audit_npc_outfit_isolated_brti import isolate
from acnh303_babybed_texture_export import convert
from audit_npc_outfit_shared_models import rgba
from build_static_preview_evidence import BASELINE,require
from audit_npc_outfit_model_inventory import UPSTREAM

# Historical PNG byte digests independently read at the pinned source revision.
HISTORICAL={
    377:("NpcSpCml","d165db93575487fd08f2346e0be6c2fd68e226fe","b6c43b5537bed274980fb69393f01afa330dcfbf6754be5f65b65348abf0fefa",True),
    378:("NpcSpTkkA","3d3182933aa2aa6a503587ac275c45325ce6e9db","7e650757a460161159b90a610ede603f7b1d1f9751333924cbfe11e5ef4312c7",True),
    415:("NpcSpGst","4d620c0bc7056ba75f8c8d41d275ef28eef60e83","6af2c1d0846600674377db892c203aa2802d1ddadf9d68e1dca3226b31ea5004",False),
    416:("NpcSpOtg","7c41c92401c569b2a9b6bc65c2e6c9d9abe3b37f","7715036a8e03a7daf68870ba3742fcdb6aecca1a648ee0ace5942b3476da0413",True),
    423:("NpcSpTkkB","64397a559444d15216a33827727d99710af334a8","c8479b13e1d56879c3f99cee9c2443e4cefd930bdd41a8795c0d394559b1fc72",True),
    14611:("NpcSpPge","3ad81581cc39673f3a2661ee4852b71a39034ed9","e8ee322ca3b8279697b3610c9a21f627f21a8d15ed97ddbb613b4d14cbfae79c",True),
}

def sha(raw):return hashlib.sha256(raw).hexdigest()

def main():
    p=argparse.ArgumentParser()
    for name in ("upstream","links","wimgt","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();dst=a.output.resolve();dst.mkdir(parents=True,exist_ok=True)
    require(not dst.is_relative_to(a.upstream.resolve()),"derived output only")
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    m=json.loads(a.links.read_text("utf-8"))
    require(m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM and len(m["records"])==7,"source identity")
    grouped=defaultdict(list)
    for row in m["records"]:grouped[row["bromide_item_id"]].append(row)
    require(len(grouped)==6,"photo scope")
    records=[];counts=Counter()
    for item,rows in sorted(grouped.items()):
        src=rows[0]["original_photo_archive"]
        require(all(r["original_photo_archive"]==src for r in rows),"shared archive identity")
        raw=git("show",UPSTREAM+":"+src["path"])
        require(sha(raw)==src["sha256"] and len(raw)==src["bytes"],"archive digest")
        proofs=[];errors=[];groups=0
        for leafname,leaf in nested_files(raw,src["path"],af):
            for offset,bn in ([(0,leaf)] if af.detect(leaf)=="bntx" else valid_bntx_slices(leaf)):
                groups+=1
                try:
                    native=parse_bntx(bn);counts["expected_textures"]+=len(native)
                    with tempfile.TemporaryDirectory() as td:
                        full=defaultdict(list)
                        for path,_,_ in convert(a.wimgt.resolve(),bn,Path(td),180):
                            data=path.read_bytes();full[rgba(data)].append(data)
                    require(sum(map(len,full.values()))==len(native),"full texture count")
                    observed=Counter();pending=[]
                    for t in native:
                        probe=isolate(bn,t["index"]);n=parse_bntx(probe)
                        require(len(n)==1 and {k:v for k,v in n[0].items() if k!="index"}=={k:v for k,v in t.items() if k!="index"},"native texture identity")
                        with tempfile.TemporaryDirectory() as td:
                            out=convert(a.wimgt.resolve(),probe,Path(td),180)
                            require(len(out)==1,"isolated image count")
                            key=rgba(out[0][0].read_bytes())
                        require(key[:2]==(t["width"],t["height"]) and key in full,"pixel identity")
                        observed[key]+=1;pending.append((t,full[key][0],key,sha(probe)))
                    require(observed==Counter({k:len(v) for k,v in full.items()}),"complete pixel multiset")
                    for t,payload,key,probe_sha in pending:
                        path=Path("pixels")/str(item)/f"{groups}_{t['index']}.png"
                        target=dst/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(payload)
                        require(sha(target.read_bytes())==sha(payload),"PNG readback")
                        proofs.append({"member":leafname,"offset":offset,"brti_name":t["name"],"brti_index":t["index"],"width":t["width"],"height":t["height"],"bntx_sha256":sha(bn),"isolated_probe_sha256":probe_sha,"path":path.as_posix(),"sha256":sha(payload),"rgba_sha256":key[2]})
                        counts["verified_textures"]+=1
                except Exception as e:errors.append({"member":leafname,"offset":offset,"error":str(e)})
        historical_name,blob,digest,listed=HISTORICAL[item]
        historical_path="assets/images/villager/photos/"+historical_name+".png"
        old=git("show",UPSTREAM+":"+historical_path)
        require(hashlib.sha1(b"blob "+str(len(old)).encode()+bytes([0])+old).hexdigest()==blob,"historical PNG blob")
        require(sha(old)==digest,"historical PNG digest")
        old_rgba=rgba(old);require(old_rgba[:2]==(256,256),"historical PNG dimensions")
        matching=[v["path"] for v in proofs if (v["width"],v["height"],v["rgba_sha256"])==old_rgba]
        historical={"path":historical_path,"git_blob":blob,"sha256":digest,"rgba_sha256":old_rgba[2],"previous_manifest_match":listed,"original_pixel_matches":matching,"pixel_equivalent":bool(matching)}
        counts["historical_png_verified"]+=1
        counts["historical_pixel_equivalent"]+=int(bool(matching))
        if proofs and not errors:counts["fully_verified_archives"]+=1
        counts["archives"]+=1
        records.append({"photo_item_id":item,"source_rows":[{"source_index":r["source_index"],"res_name":r["res_name"],"label":r["label"]} for r in rows],"archive":src,"textures":proofs,"historical_png":historical,"errors":errors,"native_icon_verified":False,"runtime_verified":False})
    result={"schema":"acnh-npc-photo-item-pixel-proof-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"summary":dict(counts),"records":records,"native_icon_verified":False,"runtime_verified":False}
    (dst/"manifest.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("NPC_PHOTO_PIXEL_PROOF",json.dumps(result,ensure_ascii=True))
    require(counts["fully_verified_archives"]==6 and counts["expected_textures"]==counts["verified_textures"],"photo pixel proof incomplete")
if __name__=="__main__":main()
