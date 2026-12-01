#!/usr/bin/env python3
"""Construct a non-destructive, exact-object release integration commit.

The static catalog scope accepts the two explicitly derived previews, never
marks native composite icons, runtime SKU, or model/room geometry verified.
"""
import argparse, hashlib, json, os, subprocess, tempfile
from pathlib import Path

BASE="cd9f683bc303768a6358e6aa45b25fd7778e90b2"
MAIN="58509d0fbdc16633c45ade86c33ef364fa207ae0"
PINS={
 "acnh-3.0.3":"eccd218726a0be44fdd309a2f008af696d431cce",
 "converted-3.0.3":"c8f2d1df84e4f0da0d260b997e7c1012fa34bceb",
 "rebuilt-3.0.3":"902d2b62054afee413b18057ee8bd13528456e8f",
 "metadata-3.0.3":"2d460dc78693b2f802bf6da5e5b568266e2fb715",
 "villager-images-3.0.3":"173e8ff49d48841c924ffb8bd037dd503f425be6",
 "itemparam-named-3.0.3":"77da9d26f4d20fa647db5855a6435668e2edf983",
 "remake-3.0.3":"255ad866ded9233fe8719ced5518dcef336f5d41",
 "preference-3.0.3":"5ce0e38c921a6ba36661ec30053dadb79401dede",
 "fresh-images-3.0.3":"10a44fddc038245bcd014f10694990e1e2bf0f81",
 "release-audit-3.0.3":"28a40db8305c14b58a52fdeff1d0219e59e581a2",
 "final-release-3.0.3":"6e4606bd26029abd8cb63df1ecf59e39f0adfbae",
}
PREFIXES=("e10617820db06889e1638499478da0de_NCA/","UnPack/","assets/","derived/","resource-manifests/")
def require(v,msg):
    if not v:raise ValueError(msg)
def git(*args,data=None,env=None):
    return subprocess.check_output(["git",*args],input=data,env=env)
def tree(ref):
    result={}
    for row in git("ls-tree","-r","-z",ref).split(b"\0"):
        if row:
            meta,path=row.split(b"\t",1)
            mode,kind,oid=meta.decode().split()
            require(kind in ("blob","commit"),"unexpected object type")
            result[path.decode("utf-8")]=(mode,oid)
    return result
def merge3(base,left,right):
    result={}
    for p in sorted(set(base)|set(left)|set(right)):
        a,b,c=base.get(p),left.get(p),right.get(p)
        if b==c:v=b
        elif a==b:v=c
        elif a==c:v=b
        else:raise ValueError("three-way conflict: "+p)
        if v is not None:result[p]=v
    return result
def digest(pin,path):
    with subprocess.Popen(["git","show",pin+":"+path],stdout=subprocess.PIPE) as p:
        h=hashlib.sha256()
        for block in iter(lambda:p.stdout.read(1024*1024),b""):h.update(block)
        require(p.wait()==0,"cannot read "+path)
    return h.hexdigest()
def read(pin,path):return json.loads(git("show",pin+":"+path))
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--head",required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    require(git("rev-parse","refs/remotes/origin/main").decode().strip()==MAIN,"main moved; re-pin and audit")
    for name,pin in PINS.items():
        require(git("rev-parse","refs/remotes/origin/resource/"+name).decode().strip()==pin,"resource branch moved: "+name)
    base,head,current=map(tree,(BASE,a.head,MAIN))
    merged=merge3(base,head,current)
    resource_counts={}
    trees={}
    for name,pin in PINS.items():
        entries=tree(pin)
        trees[name]=entries
        selected={p:v for p,v in entries.items() if p.startswith(PREFIXES)}
        resource_counts[name]=len(selected)
        for path,value in selected.items():
            require(path not in merged or merged[path]==value,"resource path conflict "+name+": "+path)
            merged[path]=value
    folded={}
    for path in merged:
        key=path.casefold()
        require(key not in folded or folded[key]==path,"case-fold collision: "+path)
        folded[key]=path
    for name,path,count in (("acnh-3.0.3","resource-manifests/original-3.0.3.json",33651),
                            ("converted-3.0.3","resource-manifests/converted-3.0.3.json",34769)):
        m=read(PINS[name],path)
        require(m["complete"] and len(m["files"])==count,"archive manifest coverage "+name)
        for p,meta in m["files"].items():
            require(merged.get(p,("", ""))[1]==meta["git_blob"],"archive manifest blob "+p)
    fresh=PINS["fresh-images-3.0.3"]
    f=read(fresh,"derived/studio/3.0.3/fresh-images/closure-manifest.json")
    require(f["counts"]["fresh_sources"]==32626 and f["counts"]["fresh_png_archived"]==419 and f["all_sources_have_canonical_image"],"fresh image closure")
    supplement=read(fresh,"derived/studio/3.0.3/fresh-images/supplemental-image-manifest.json")
    require(len(supplement["files"])==419,"supplemental coverage")
    for item in supplement["files"]:
        require(item["png_path"] in merged,"supplemental PNG absent "+item["png_path"])
    release=PINS["release-audit-3.0.3"]
    rm=read(release,"derived/studio/3.0.3/release-audit/release-scope-manifest.json")
    require(len(rm["extra_png_references"])==56 and len(rm["parasol_models"])==3,"extra resource coverage")
    for row in rm["extra_png_references"]+rm["parasol_models"]:
        require(merged.get(row["path"],("",""))[1]==row["git_blob"],"extra archived blob "+row["path"])
    final=PINS["final-release-3.0.3"]
    root="derived/studio/3.0.3/final-release/"
    gate=read(final,root+"static-release-manifest.json")
    require(gate["static_catalog_scope_gate"] and gate["original_image_sources"]==32626 and gate["extra_png_references"]==56 and gate["variant_display_coverage"]==13056 and gate["native_variant_icons"]==13054 and gate["derived_previews"]==2,"static scope gate")
    require(not gate["native_composite_icon_gate"] and not gate["geometry_and_rooms_verified"] and not gate["runtime_verified"] and not gate["publication_ready"] and gate["sku_enabled"]==0,"scope flags")
    require(digest(final,root+"unified-v1.3.sqlite3.zst")==gate["compressed_sqlite_sha256"],"final database bytes")
    for preview in gate["previews"]:
        require(preview["kind"]=="derived_blender_preview" and not preview["native_icon_verified"] and digest(final,preview["path"])==preview["sha256"],"preview identity")
    # Build the exact union from Git object IDs, without copying or deleting worktree files.
    with tempfile.TemporaryDirectory() as tmp:
        env={**os.environ,"GIT_INDEX_FILE":str(Path(tmp)/"index")}
        git("read-tree","--empty",env=env)
        data=b"".join((mode+" "+oid+"\t"+p).encode("utf-8")+b"\0" for p,(mode,oid) in sorted(merged.items()))
        git("update-index","--info-only","-z","--index-info",data=data,env=env)
        oid=git("write-tree","--missing-ok",env=env).decode().strip()
    require(tree(oid)==merged,"candidate tree mismatch")
    parents=list(dict.fromkeys([a.head,MAIN,*PINS.values()]))
    args=["commit-tree",oid]
    for parent in parents:args+=["-p",parent]
    commit=git(*args,data=b"Integrate audited ACNH 3.0.3 static resource release V1.3\n").decode().strip()
    require(tree(commit)==merged,"candidate commit mismatch")
    report={"schema":"acnh-studio-release-integration-v1","head":a.head,"main":MAIN,"resource_pins":PINS,
            "branch_resource_counts":resource_counts,"union_paths":len(merged),"resource_paths":sum(p.startswith(PREFIXES) for p in merged),
            "candidate_tree":oid,"candidate_commit":commit,"static_catalog_scope_gate":True,
            "original_image_sources":32626,"native_variant_icons":13054,"derived_previews":2,
            "all_variant_native_icons_complete":False,"geometry_and_rooms_verified":False,"runtime_verified":False,
            "publication_ready":False,"merge_candidate_ready":True}
    a.out.mkdir(parents=True,exist_ok=False)
    (a.out/"integration.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps(report,ensure_ascii=False))
if __name__=="__main__":main()
