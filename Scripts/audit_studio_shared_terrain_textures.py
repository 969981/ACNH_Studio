#!/usr/bin/env python3
"""Locate exact original shared terrain BRTI names; never infer a runtime binding."""
import argparse,json,re,subprocess
from pathlib import Path
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,valid_bntx_slices,parse_bntx,MAX_SIZE
from prove_studio_model_materials import prove_group
from audit_studio_structure_resources import sha,blob_sha
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require

TARGETS={"mCliff_Alb","mWinterSnow_Nrm"}
PRIORITY=re.compile(r"cliff|terrain|field|ground|slope|snow|winter|season|weather|common|shared|global|texture|landscape",re.I)
EXT=re.compile(r"\.(?:zs|sarc|pack|bfres|bntx)$",re.I)

def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","wimgt","output"):p.add_argument("--"+k,type=Path,required=True)
    p.add_argument("--limit",type=int,default=1500)
    p.add_argument("--offset",type=int,default=0)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"pinned upstream")
    require(not out.is_relative_to(a.upstream.resolve()),"separate output")
    entries=[]
    for line in git("ls-tree","-r","-l",UPSTREAM).decode().splitlines():
        meta,path=line.split("\t",1);mode,kind,blob,size=meta.split()
        if kind!="blob" or not re.search(r"_NCA/\d+/",path) or not EXT.search(path):continue
        if not PRIORITY.search(path) or Path(path).name.startswith("Layout_"):continue
        entries.append({"path":path,"git_blob":blob,"size":int(size)})
    def priority(r):
        n=Path(r["path"]).name
        return (not bool(re.search(r"cliff|snow|winter",n,re.I)),not bool(re.search(r"terrain|field|ground|slope",n,re.I)),not bool(re.search(r"common|shared|global|texture",n,re.I)),r["path"])
    entries.sort(key=priority)
    require(bool(entries) and a.limit>0 and a.offset>=0,"candidate domain")
    selected=entries[a.offset:a.offset+a.limit];scanned=[];errors=[];matches=[];proof_errors=[];cache={}
    for index,r in enumerate(selected):
        if index%10==0:print("SHARED_TERRAIN_PROGRESS",a.offset,index,len(selected),flush=True)
        path=r["path"];blob=r["git_blob"]
        try:
            require(r["size"]<=MAX_SIZE,"archive size bound")
            raw=git("show",UPSTREAM+":"+path)
            require(len(raw)==r["size"] and blob_sha(raw)==blob,"original archive identity")
            for member,leaf in nested_files(raw,path,af):
                for off,bn in ([(0,leaf)] if af.detect(leaf)=="bntx" else valid_bntx_slices(leaf)):
                    textures=parse_bntx(bn);hits=[t for t in textures if t["name"] in TARGETS]
                    if not hits:continue
                    digest=sha(bn)
                    for t in hits:
                        rec={**r,"archive_sha256":sha(raw),"member":member,"offset":off,"bntx_sha256":digest,"texture":t,"runtime_binding_verified":False}
                        try:
                            if digest not in cache:cache[digest]=prove_group(bn,textures,a.wimgt.resolve())
                            proof=[(x,pix,rgba,probe) for x,pix,rgba,probe in cache[digest] if x==t]
                            require(len(proof)==1,"exact BRTI proof")
                            _,payload,rgba,probe=proof[0];png=sha(payload);rel=f"pixels/{png}.png"
                            dst=out/rel;dst.parent.mkdir(exist_ok=True);dst.write_bytes(payload)
                            require(sha(dst.read_bytes())==png,"pixel readback")
                            rec.update(pixel_verified=True,png_path=rel,png_sha256=png,rgba_sha256=rgba,probe_sha256=probe)
                        except Exception as e:
                            rec.update(pixel_verified=False,error=str(e));proof_errors.append({"path":path,"name":t["name"],"error":str(e)})
                        matches.append(rec)
            scanned.append(r)
        except Exception as e:errors.append({**r,"error":str(e)})
    summary={"candidate_archives":len(entries),"attempted":len(selected),"scanned":len(scanned),"archive_errors":len(errors),"unscanned":len(entries)-len(selected),"proof_errors":len(proof_errors),"targets":{n:{"exact_brti_matches":sum(x["texture"]["name"]==n for x in matches),"pixel_verified":sum(x["texture"]["name"]==n and x["pixel_verified"] for x in matches),"distinct_rgba":len({x["rgba_sha256"] for x in matches if x["texture"]["name"]==n and x["pixel_verified"]})} for n in sorted(TARGETS)}}
    require(len(scanned)+len(errors)==len(selected),"archive partition")
    result={"schema":"acnh-studio-shared-terrain-texture-audit-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"summary":summary,"scanned":scanned,"selection_offset":a.offset,"selection_limit":a.limit,"unscanned":entries[:a.offset]+entries[a.offset+len(selected):],"errors":errors,"matches":matches,"proof_errors":proof_errors,"runtime_binding_verified":False}
    (out/"manifest.json").write_text(json.dumps(result,indent=2)+"\n","utf-8")
    print("STUDIO_SHARED_TERRAIN_TEXTURE_AUDIT",json.dumps(summary),flush=True)
    print("STUDIO_SHARED_TERRAIN_MATCHES",json.dumps(matches[:30]),flush=True)
if __name__=="__main__":main()
