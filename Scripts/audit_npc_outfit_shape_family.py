#!/usr/bin/env python3
"""Find cross-prefix garment shape candidates and read original model headers."""
import argparse,json,re,subprocess,hashlib
from collections import Counter,defaultdict
from pathlib import Path
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,MAX_SIZE
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require
SUFFIX=".Nin_NX_NVN.zs"

def names(stem):
    # Separate resource category and role from the style string.
    m=re.match(r"^(Tops|Bottoms|Onepiece|DressUp)(Tex|Model|Mdl|Shape)?(.+)$",stem)
    if not m:return None
    cat,role,rest=m.groups()
    # NPC identifier + two-digit variation is a hypothesis, not a decoded field.
    family=re.sub(r"[A-Z][a-z]{2}[0-9]{2}$","",rest)
    return cat,role or "bare",rest,family

def main():
    p=argparse.ArgumentParser();p.add_argument("--upstream",type=Path,required=True);p.add_argument("--native",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"source identity")
    native=json.loads(a.native.read_text("utf-8"));require(native["source_sha256"]==BASELINE and native["upstream_commit"]==UPSTREAM,"report identity")
    inventory=defaultdict(list);prefixes=Counter()
    for line in git("ls-tree","-r","HEAD").decode().splitlines():
        head,path=line.split("\t",1);mode,kind,blob=head.split()
        if kind!="blob" or "/Model/" not in path or not path.endswith(SUFFIX):continue
        stem=Path(path).name[:-len(SUFFIX)];n=names(stem)
        if n is None:continue
        cat,role,rest,family=n;prefixes[cat+"_"+role]+=1
        inventory[cat].append({"path":path,"git_blob":blob,"stem":stem,"role":role,"style":rest,"family":family})
    gaps=[r for r in native["records"] if not any(x.get("model_header_candidates",{}).get("FMDL",0)>0 for x in r["leaves"])]
    require(len(gaps)==37,"gap scope")
    counts=Counter();records=[];cache={};errors=[]
    for r in gaps:
        stem=r["archive"]["stem"];n=names(stem);candidates=[]
        if n:
            cat,role,rest,family=n
            for m in inventory[cat]:
                if m["path"]==r["archive"]["path"] or m["role"]=="Tex":continue
                # Require matching category and exact style/base or explicit variation suffix.
                style=m["style"]
                reasons=[]
                if style==rest:reasons.append("same_style")
                if len(family)>=4 and style==family:reasons.append("exact_stripped_style")
                if len(family)>=4 and re.fullmatch(re.escape(family)+r"(?:[A-Z][a-z]{2})?[0-9]{2}",style):reasons.append("style_variant")
                if not reasons:continue
                candidates.append({**m,"reasons":reasons})
        counts["items"]+=1
        if candidates:counts["items_with_shape_candidates"]+=1
        inspected=[]
        # All exact-family candidates are read, no arbitrary top-N choice.
        for m in candidates:
            blob=m["git_blob"]
            if blob not in cache:
                try:
                    raw=git("show",UPSTREAM+":"+m["path"])
                    require(len(raw)<=MAX_SIZE,"archive size cap")
                    require(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,"blob identity")
                    leaves=[]
                    for label,data in nested_files(raw,m["path"],af):
                        if af.detect(data)=="bfres":
                            leaves.append({"member":label,"sha256":hashlib.sha256(data).hexdigest(),"fmdl":data.count(b"FMDL"),"fshp":data.count(b"FSHP"),"fvtx":data.count(b"FVTX")})
                    cache[blob]={"bfres_leaves":leaves,"has_geometry_magic":any(l["fmdl"] and l["fshp"] and l["fvtx"] for l in leaves)}
                except Exception as exc:
                    cache[blob]={"error":str(exc),"has_geometry_magic":False};errors.append({"path":m["path"],"error":str(exc)})
            inspected.append({**m,**cache[blob]})
        geometry=[m for m in inspected if m["has_geometry_magic"]]
        if geometry:counts["items_with_geometry_header_candidates"]+=1
        if len(geometry)==1:counts["items_with_unique_geometry_header_candidate"]+=1
        counts["candidate_references"]+=len(inspected)
        records.append({"item":r["item"],"archive":r["archive"],"parsed_name":n,"candidates":inspected,"selected_geometry":None,"native_geometry_binding_verified":False})
    result={"schema":"acnh-npc-outfit-shape-family-v2","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"prefix_inventory":dict(prefixes),"summary":dict(counts),"unique_blobs_inspected":len(cache),"errors":errors,"records":records,"resolved":0}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k not in ("records","errors")},ensure_ascii=True))
    print("NPC_SHAPE_EXAMPLES",json.dumps([{"item":r["item"]["item_id"],"stem":r["archive"]["stem"],"candidates":[{"stem":m["stem"],"geometry":m["has_geometry_magic"]} for m in r["candidates"][:8]]} for r in records[:12]],ensure_ascii=True))
if __name__=="__main__":main()
