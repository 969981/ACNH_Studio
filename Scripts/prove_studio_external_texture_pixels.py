#!/usr/bin/env python3
"""Prove candidate BRTI pixels; distinguish byte/pixel ambiguity from missing source.
Do not choose a remake variant or certify native runtime material binding.
"""
import argparse,hashlib,json,subprocess
from collections import defaultdict,Counter
from pathlib import Path
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,valid_bntx_slices,parse_bntx,MAX_SIZE
from prove_studio_model_materials import prove_group
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require

MATERIAL_SHA="2b07ebc037c749856d84d2a105ad65601c4ff708869102997103551a33c88745"
def sha(b):return hashlib.sha256(b).hexdigest()
def group_key(c):return (c["archive_path"],c["git_blob"],c["archive_sha256"],c["member"],c["offset"],c["bntx_sha256"])
def candidate_key(c):return (*group_key(c),c["texture"]["index"])
def classify(matches,proofs):
    if not matches:return "no_candidate",[]
    if any(candidate_key(c) not in proofs for c in matches):return "incomplete_proof",[]
    variants=defaultdict(list)
    for c in matches:
        p=proofs[candidate_key(c)]
        variants[(p["width"],p["height"],p["rgba_sha256"])].append({**c,"pixel_proof":p})
    return ("pixel_equivalent_candidates" if len(variants)==1 else "distinct_pixel_candidates"),[
        {"width":w,"height":h,"rgba_sha256":digest,"candidates":rows}
        for (w,h,digest),rows in sorted(variants.items())]

def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","inventory","wimgt","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    require(not out.is_relative_to(a.upstream.resolve()),"separate output")
    raw=a.inventory.read_bytes();m=json.loads(raw);s=m["summary"]
    require(m["schema"]=="acnh-studio-external-texture-inventory-v1" and m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM and m["material_manifest_sha256"]==MATERIAL_SHA,"inventory provenance")
    require(s["blocked_models"]==54 and s["unresolved_images"]==156 and s["multiple"]==85 and s["none"]==71 and s["archive_errors"]==0,"inventory partition")
    requests=m["records"]
    require(len(requests)==156 and len({(r["item_id"],r["image_index"]) for r in requests})==156,"request identity")
    require(sum(bool(r["matches"]) for r in requests)==85,"matched request count")
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    archives=defaultdict(lambda:defaultdict(dict))
    for r in requests:
        for c in r["matches"]:
            require(c["texture"]["name"]==r["texture_name"],"exact BRTI name")
            key=group_key(c);ak=key[:3];gk=key[3:];idx=c["texture"]["index"]
            old=archives[ak][gk].setdefault(idx,c["texture"])
            require(old==c["texture"],"conflicting candidate metadata")
    proofs={};errors=[];counts=Counter();png_dir=out/"pixels";png_dir.mkdir(exist_ok=True)
    for ak,groups in sorted(archives.items()):
        path,blob,digest=ak
        try:
            data=git("show",UPSTREAM+":"+path)
            require(len(data)<=MAX_SIZE and sha(data)==digest and hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==blob,"archive identity")
            seen=set()
            for member,leaf in nested_files(data,path,af):
                for off,bn in ([(0,leaf)] if af.detect(leaf)=="bntx" else valid_bntx_slices(leaf)):
                    gk=(member,off,sha(bn))
                    if gk not in groups:continue
                    require(gk not in seen,"duplicate group");seen.add(gk)
                    try:
                        native=parse_bntx(bn);targets=groups[gk]
                        by_idx={t["index"]:t for t in native}
                        require(all(by_idx.get(i)==t for i,t in targets.items()),"native candidate metadata")
                        decoded=prove_group(bn,native,a.wimgt.resolve())
                        pending={}
                        for t,payload,rgba_digest,probe_sha in decoded:
                            if t["index"] not in targets:continue
                            png_sha=sha(payload);rel=f"pixels/{png_sha}.png";file=out/rel
                            if file.exists():require(sha(file.read_bytes())==png_sha,"existing PNG digest")
                            else:file.write_bytes(payload)
                            require(sha(file.read_bytes())==png_sha,"PNG readback")
                            pending[(*ak,*gk,t["index"])]={"width":t["width"],"height":t["height"],"rgba_sha256":rgba_digest,"png_sha256":png_sha,"png":rel,"isolated_bntx_sha256":probe_sha}
                        require(len(pending)==len(targets),"complete group proof")
                        proofs.update(pending);counts["proven_groups"]+=1
                    except Exception as e:errors.append({"archive_path":path,"member":member,"offset":off,"error":str(e)})
            require(seen==set(groups),"candidate group coverage")
        except Exception as e:errors.append({"archive_path":path,"error":str(e)})
    rows=[];model_states=defaultdict(list)
    for r in requests:
        status,variants=classify(r["matches"],proofs);counts[status]+=1
        model_states[r["item_id"]].append(status)
        rows.append({**{k:v for k,v in r.items() if k!="matches"},"candidate_count":len(r["matches"]),"status":status,"pixel_variants":variants,"unproven_candidates":[c for c in r["matches"] if candidate_key(c) not in proofs],"native_binding_verified":False})
    unique_candidates=sum(len(v) for groups in archives.values() for v in groups.values())
    require(sum(counts[k] for k in ("no_candidate","incomplete_proof","pixel_equivalent_candidates","distinct_pixel_candidates"))==156,"classification partition")
    result={"schema":"acnh-studio-external-texture-pixel-proof-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"inventory_sha256":sha(raw),"material_manifest_sha256":MATERIAL_SHA,"summary":{"blocked_models":54,"requests":156,"candidate_archives":len(archives),"candidate_groups":sum(map(len,archives.values())),"unique_candidates":unique_candidates,"proven_candidates":len(proofs),"unique_pngs":len(list(png_dir.glob("*.png"))),"models_all_requests_pixel_equivalent":sum(all(x=="pixel_equivalent_candidates" for x in states) for states in model_states.values()),"errors":len(errors),**dict(counts)},"native_material_binding_verified":False,"runtime_verified":False,"records":rows,"errors":errors}
    (out/"manifest.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_EXTERNAL_TEXTURE_PIXEL_PROOF",json.dumps(result["summary"]))
    print("STUDIO_EXTERNAL_TEXTURE_PIXEL_ERRORS",json.dumps(errors[:20],ensure_ascii=True))
if __name__=="__main__":main()
