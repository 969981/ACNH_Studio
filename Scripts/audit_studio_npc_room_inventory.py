#!/usr/bin/env python3
"""Inventory pinned original room assets; preserve BYML values without invented semantics."""
import argparse,collections,json,re,subprocess,tempfile
from pathlib import Path,PurePosixPath
from contextlib import closing
import acnh_formats as af
from catalog_api import Catalog,prepare_database,sha as file_sha
from audit_npc_outfit_model_inventory import UPSTREAM
from audit_studio_structure_resources import sha,blob_sha
from build_static_preview_evidence import BASELINE,require
from probe_acnh_babybed_textures import nested_files,MAX_SIZE

NCA=re.compile(r"_NCA/\d+/")
ROOM=re.compile(r"npcroom|nnpchouse|npchouse|room|interior|house|wall|floor",re.I)
ARCHIVE=re.compile(r"\.(?:zs|sarc|pack|bfres|bntx|byml|byaml|bcsv)$",re.I)
DIRECT=re.compile(r"(?:^|/)Param/NpcRoom/([^/]+)\.by(?:a)?ml(?:\.zs)?$",re.I)
ROOM_MEMBER=re.compile(r"(?:^|/)(?:NpcRoom|NnpcRoom)/([^/]+)\.by(?:a)?ml(?:\.zs)?$",re.I)
BYML_NAME=re.compile(r"^(.+)\.by(?:a)?ml(?:\.zs)?$",re.I)

def exact_room(label):
    # nested_files labels may include archive/member separators.
    return DIRECT.search(re.sub(r"/(?:zstd|yaz0)$","",label.replace("::","/").replace("!","/")))

def member_candidate(label,identities):
    clean=re.sub(r"/(?:zstd|yaz0)$","",label)
    m=exact_room(clean)
    if m:return m.group(1),"exact_param_npcroom_path"
    m=ROOM_MEMBER.search(clean)
    if m:return m.group(1),"room_directory_candidate"
    m=BYML_NAME.fullmatch(PurePosixPath(clean).name)
    if m and m.group(1) in identities:return m.group(1),"npc_stem_only_candidate"
    return None

def keys(value,counts):
    if isinstance(value,dict):
        for k,v in value.items():
            counts[k]+=1;keys(v,counts)
    elif isinstance(value,list):
        for v in value:keys(v,counts)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--upstream",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--archive-limit",type=int,default=250)
    p.add_argument("--offset",type=int,default=0)
    a=p.parse_args();out=a.output.resolve()
    require(0<a.archive_limit<=300 and a.offset>=0,"bounded archive scan")
    require(not out.is_relative_to(a.upstream.resolve()),"separate output")
    out.mkdir(parents=True,exist_ok=True)
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"pinned upstream")
    with tempfile.TemporaryDirectory() as td:
        db=prepare_database(Path(td));require(file_sha(db)==BASELINE,"catalog identity")
        with closing(Catalog(db).connect()) as con:
            identities={r[0] for r in con.execute("SELECT res_name FROM npc_npc_identity")}
    require(len(identities)==489,"NPC baseline")
    direct=[];archives=[];geometry=[];tables=[]
    for line in git("ls-tree","-r",UPSTREAM).decode().splitlines():
        meta,path=line.split("\t",1);mode,kind,blob=meta.split()
        if kind!="blob" or not NCA.search(path):continue
        n=PurePosixPath(path).name
        rec={"path":path,"git_blob":blob}
        if member_candidate(path,identities):direct.append(rec)
        elif ARCHIVE.search(n) and ROOM.search(n):
            if "/Model/" in path:geometry.append(rec)
            elif n.lower().endswith((".bcsv",".byml",".byaml")):tables.append(rec)
            elif re.search(r"npcroom|nnpchouse|npchouse|room|interior|house",n,re.I):archives.append(rec)
        elif re.search(r"param",n,re.I) and re.search(r"\.(?:zs|sarc|pack)$",n,re.I):archives.append(rec)
    archives.sort(key=lambda r:(not bool(re.search("npcroom|nnpchouse|npchouse",r["path"],re.I)),not bool(re.search("room|interior|house",PurePosixPath(r["path"]).name,re.I)),r["path"]))
    selected=archives[a.offset:a.offset+a.archive_limit]
    direct_selected=direct if a.offset==0 else []
    unscanned=archives[:a.offset]+archives[a.offset+len(selected):]
    print("NPC_ROOM_CANDIDATE_SAMPLE",json.dumps(selected[:20]),flush=True)
    rows=[];errors=[];scanned=[];seen=set();counts=collections.Counter()
    def read(r):
        raw=git("show",r["git_blob"])
        require(len(raw)<=MAX_SIZE and blob_sha(raw)==r["git_blob"],"original blob identity")
        return raw
    def record(r,label,raw):
        match=member_candidate(label,identities)
        if not match:return
        require(af.detect(raw)=="byml","exact room member not BYML")
        ident,evidence=match;digest=sha(raw);key=(r["path"],label,digest)
        require(key not in seen,"duplicate room member")
        parsed=af.parse_byml(raw);doc=parsed["root"]
        key_counts=collections.Counter();keys(doc,key_counts);counts.update(key_counts)
        payload=json.dumps(parsed,ensure_ascii=False,sort_keys=True,allow_nan=False).encode("utf-8")
        path=f"rooms/{digest}.json";dst=out/path;dst.parent.mkdir(exist_ok=True);dst.write_bytes(payload)
        rows.append({**r,"member":label,"room_stem":ident,"path_evidence":evidence,"exact_npc_res_name_match":ident in identities,"byml_sha256":digest,"json_path":path,"json_sha256":sha(payload),"root_type":type(doc).__name__,"key_counts":dict(key_counts),"runtime_binding_verified":False})
        seen.add(key)
    for i,r in enumerate(direct_selected+selected):
        if i%10==0:print("NPC_ROOM_PROGRESS",i,len(direct_selected)+len(selected),flush=True)
        try:
            raw=read(r)
            if member_candidate(r["path"],identities):
                data=af.decompress(raw,limit=MAX_SIZE)[0] if af.detect(raw) in ("zstd","yaz0") else raw
                record(r,r["path"],data)
            else:
                for label,data in nested_files(raw,r["path"],af):
                    if member_candidate(label,identities):record(r,label,data)
            scanned.append(r)
        except Exception as e:errors.append({**r,"error":str(e)})
    matched={r["room_stem"] for r in rows if r["exact_npc_res_name_match"]}
    summary={"npc_catalog_identities":len(identities),"direct_room_candidates":len(direct),"direct_selected":len(direct_selected),"archive_candidates":len(archives),"archive_selected":len(selected),"scanned":len(scanned),"errors":len(errors),"unscanned_archives":len(archives)-len(selected),"parsed_room_sources":len(rows),"exact_room_path_sources":sum(r["path_evidence"]=="exact_param_npcroom_path" for r in rows),"exact_npc_stem_candidates":len(matched),"geometry_filename_candidates":len(geometry),"table_filename_candidates":len(tables)}
    require(len(scanned)+len(errors)==len(direct_selected)+len(selected),"scan partition")
    report={"schema":"acnh-studio-npc-room-inventory-v1","upstream_commit":UPSTREAM,"catalog_sha256":BASELINE,"summary":summary,"room_sources":rows,"key_counts":dict(counts),"npc_stems_without_exact_candidate":sorted(identities-matched),"geometry_candidates":geometry,"table_candidates":tables,"scanned":scanned,"errors":errors,"selection_offset":a.offset,"selection_limit":a.archive_limit,"unscanned_archives":unscanned,"direct_candidates":direct,"npc_catalog_stems":sorted(identities),"native_room_geometry_verified":False,"runtime_binding_verified":False}
    (out/"manifest.json").write_text(json.dumps(report,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    print("STUDIO_NPC_ROOM_INVENTORY",json.dumps(summary),flush=True)
if __name__=="__main__":main()
