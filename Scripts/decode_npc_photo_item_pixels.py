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
        if proofs and not errors:counts["fully_verified_archives"]+=1
        counts["archives"]+=1
        records.append({"photo_item_id":item,"source_rows":[{"source_index":r["source_index"],"res_name":r["res_name"],"label":r["label"]} for r in rows],"archive":src,"textures":proofs,"errors":errors,"native_icon_verified":False,"runtime_verified":False})
    result={"schema":"acnh-npc-photo-item-pixel-proof-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"summary":dict(counts),"records":records,"native_icon_verified":False,"runtime_verified":False}
    (dst/"manifest.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("NPC_PHOTO_PIXEL_PROOF",json.dumps(result,ensure_ascii=True))
    require(counts["fully_verified_archives"]==6 and counts["expected_textures"]==counts["verified_textures"],"photo pixel proof incomplete")
if __name__=="__main__":main()
