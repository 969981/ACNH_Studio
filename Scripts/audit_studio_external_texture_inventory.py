#!/usr/bin/env python3
"""Find exact BRTI names in original model-family archives; inventory only."""
import argparse,hashlib,json,re,subprocess
from collections import Counter,defaultdict
from pathlib import Path
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,valid_bntx_slices,parse_bntx,MAX_SIZE
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require

SUFFIX=".Nin_NX_NVN.zs"
FAMILY_SUFFIX=re.compile(r"(?:ReFabric|ReBody|ReColor|ReCap|ReTex|Tex|Texture|Material|Mat)(?:[0-9]+)?$")
GLOBAL=re.compile(r"(?:WinterSnow|CommonTex|CommonTexture|SharedTex|SharedTexture|CommonMaterial|SharedMaterial)",re.I)
def sha(b):return hashlib.sha256(b).hexdigest()
def stem(path):return Path(path).name[:-len(SUFFIX)]

def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","materials","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    raw=(a.materials/"manifest.json").read_bytes();m=json.loads(raw)
    require(m["schema"]=="acnh-studio-model-material-proof-v1" and m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM,"material manifest identity")
    blocked=[r for r in m["records"] if r.get("unresolved")]
    require(len(blocked)==54 and sum(len(r["unresolved"]) for r in blocked)==156,"accepted blocker partition")
    tree=[]
    for line in git("ls-tree","-r","HEAD").decode("utf-8").splitlines():
        meta,path=line.split("\t",1);mode,kind,blob=meta.split()
        if kind=="blob" and "/Model/" in path and path.endswith(SUFFIX) and not stem(path).startswith("Layout_"):
            tree.append((path,blob,stem(path)))
    requests=[];wanted=defaultdict(set)
    for r in blocked:
        path=r["archive"]["path"];base=stem(path)
        for u in r["unresolved"]:
            name=Path(u.get("uri","")).stem
            if not re.fullmatch(r"[A-Za-z0-9_]+",name):continue
            candidates=[]
            for pth,blob,s in tree:
                if pth==path:continue
                # Require the full model stem, not a partial fuzzy prefix.
                family=s.startswith(base) and FAMILY_SUFFIX.fullmatch(s[len(base):]) is not None
                shared=s==name or GLOBAL.search(s) is not None
                if family or shared:
                    candidates.append((pth,blob,"family" if family else "shared_name_candidate"))
                    wanted[(pth,blob)].add(name)
            requests.append({"item_id":r["item_id"],"scope":r["scope"],"source_archive":path,"image_index":u["index"],"texture_name":name,"candidates":candidates})
    require(len(wanted)<=2500,"bounded candidate archive scope")
    found=defaultdict(list);errors=[]
    for (path,blob),names in sorted(wanted.items()):
        try:
            data=git("show",UPSTREAM+":"+path)
            require(len(data)<=MAX_SIZE and hashlib.sha1(b"blob "+str(len(data)).encode()+bytes([0])+data).hexdigest()==blob,"archive identity")
            for member,leaf in nested_files(data,path,af):
                for off,bn in ([(0,leaf)] if af.detect(leaf)=="bntx" else valid_bntx_slices(leaf)):
                    for t in parse_bntx(bn):
                        if t["name"] in names:
                            found[(path,t["name"])].append({"archive_path":path,"git_blob":blob,"archive_sha256":sha(data),"member":member,"offset":off,"bntx_sha256":sha(bn),"texture":t})
        except Exception as e:errors.append({"path":path,"error":str(e)})
    counts=Counter()
    for r in requests:
        matches=[]
        for path,blob,reason in r.pop("candidates"):
            matches.extend({**t,"candidate_reason":reason} for t in found[(path,r["texture_name"])])
        r["matches"]=matches
        r["candidate_status"]="none" if not matches else "one" if len(matches)==1 else "multiple"
        counts[r["candidate_status"]]+=1
    report={"schema":"acnh-studio-external-texture-inventory-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"material_manifest_sha256":sha(raw),"summary":{"blocked_models":len(blocked),"unresolved_images":156,"requests_with_safe_name":len(requests),"candidate_archives":len(wanted),"archive_errors":len(errors),**dict(counts)},"records":requests,"errors":errors,"native_material_binding_verified":False,"runtime_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_EXTERNAL_TEXTURE_INVENTORY",json.dumps(report["summary"]))
if __name__=="__main__":main()
