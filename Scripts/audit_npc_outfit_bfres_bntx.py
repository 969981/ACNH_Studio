#!/usr/bin/env python3
"""Read original NPC outfit archives; validate blob, decompress, inspect BFRES and BRTI."""
import argparse, hashlib, json, struct, subprocess
from pathlib import Path
from collections import Counter
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files, valid_bntx_slices, parse_bntx, MAX_SIZE
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require

def sha(b):return hashlib.sha256(b).hexdigest()

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--upstream",type=Path,required=True)
    p.add_argument("--inventory",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    inventory=json.loads(a.inventory.read_text("utf-8"))
    require(inventory["source_sha256"]==BASELINE and inventory["upstream_commit"]==UPSTREAM and len(inventory["records"])==165,"inventory identity")
    counts=Counter();formats=Counter();records=[];cache={}
    for row in inventory["records"]:
        require(len(row["archive_candidates"])==1,"ambiguous model candidate")
        src=row["archive_candidates"][0];path=src["path"];blob=src["git_blob"]
        if blob not in cache:
            data=git("show",UPSTREAM+":"+path)
            require(len(data)<=MAX_SIZE,"source size")
            actual=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
            require(actual==blob,"original blob identity")
            leaves=[];textures=[];errors=[]
            try:
                for label,leaf in nested_files(data,path,af):
                    fmt=af.detect(leaf)
                    entry={"member":label,"format":fmt,"sha256":sha(leaf),"bytes":len(leaf)}
                    if fmt=="bfres":
                        require(len(leaf)>=0x30,"BFRES header")
                        entry["version_hex"]=hex(struct.unpack_from("<I",leaf,8)[0])
                        entry["bom_hex"]=leaf[0xc:0xe].hex()
                        entry["first_model_pointer"]=hex(struct.unpack_from("<Q",leaf,0x28)[0])
                        entry["model_header_candidates"]={m.decode():leaf.count(m) for m in (b"FMDL",b"FSHP",b"FVTX",b"FMAT")}
                    leaves.append(entry)
                    for offset,bn in ([(0,leaf)] if fmt=="bntx" else list(valid_bntx_slices(leaf))):
                        try:
                            ts=parse_bntx(bn)
                            textures.append({"member":label,"offset":offset,"bntx_sha256":sha(bn),"textures":ts})
                        except Exception as e:
                            errors.append({"member":label,"offset":offset,"error":str(e)})
            except Exception as e:errors.append({"error":str(e)})
            cache[blob]={"source_sha256":sha(data),"source_bytes":len(data),"leaves":leaves,"bntx":textures,"errors":errors}
        record=cache[blob];leaves=record["leaves"]
        counts["archive_blob_verified"]+=1
        if any(x["format"]=="bfres" for x in leaves):counts["bfres_header_observed"]+=1
        if any(x.get("model_header_candidates",{}).get("FMDL",0)>0 for x in leaves):counts["fmdl_magic_candidate"]+=1
        if record["bntx"]:counts["brti_parsed"]+=1
        if record["errors"]:counts["parse_error_item"]+=1
        for bn in record["bntx"]:
            for t in bn["textures"]:formats[t["format_hex"]]+=1
        records.append({"item":row["item"],"archive":src,**record,"geometry_verified":False,"pixel_decode_verified":False,"native_binding_verified":False})
    require(counts["archive_blob_verified"]==165,"archive coverage")
    result={"schema":"acnh-npc-outfit-bfres-bntx-v1","upstream_commit":UPSTREAM,"source_sha256":BASELINE,"summary":dict(counts),"unique_archive_blobs":len(cache),"texture_format_counts":dict(formats),"records":records,"geometry_verified":False,"pixel_decode_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k!="records"},ensure_ascii=True))
if __name__=="__main__":main()
