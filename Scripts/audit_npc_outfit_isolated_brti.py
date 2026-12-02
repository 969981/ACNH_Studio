#!/usr/bin/env python3
"""Prove BRTI name-to-pixel identity by isolated pointer-table decoding.

Never alter the original archive. Single-entry BNTX is a derived probe;
accept only a single decoded image matching the original full decode multiset.
"""
import argparse,hashlib,json,struct,subprocess,tempfile,re
from pathlib import Path
from collections import Counter,defaultdict
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,valid_bntx_slices,parse_bntx,MAX_SIZE
from acnh303_babybed_texture_export import convert
from audit_npc_outfit_shared_models import rgba,checked,glb_parts
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require

def sha(b):return hashlib.sha256(b).hexdigest()

def isolate(bn,index):
    endian="<" if bn[0xc:0xe]==b"\xff\xfe" else ">"
    count=struct.unpack_from(endian+"I",bn,0x24)[0]
    table=struct.unpack_from(endian+"Q",bn,0x28)[0]
    require(0<=index<count and table+count*8<=len(bn),"BNTX table bounds")
    ptr=struct.unpack_from(endian+"Q",bn,table+8*index)[0]
    payload=bytearray(bn)
    struct.pack_into(endian+"I",payload,0x24,1)
    struct.pack_into(endian+"Q",payload,table,ptr)
    return bytes(payload)

def main():
    p=argparse.ArgumentParser();p.add_argument("--upstream",type=Path,required=True);p.add_argument("--native",type=Path,required=True);p.add_argument("--media",type=Path,required=True);p.add_argument("--wimgt",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    native=json.loads(a.native.read_text("utf-8"));root=a.media.resolve();media=json.loads((root/"manifest.json").read_text("utf-8"))
    require(all(r["source_sha256"]==BASELINE and r["upstream_commit"]==UPSTREAM for r in (native,media)),"source identity")
    by_item={r["item_id"]:r for r in media["records"]};require(len(by_item)==165 and len(native["records"])==165,"scope")
    counts=Counter();records=[];errors=[]
    for r in native["records"]:
        item=r["item"]["item_id"];m=by_item[item];original=git("show",UPSTREAM+":"+r["archive"]["path"])
        require(len(original)<=MAX_SIZE and sha(original)==r["source_sha256"],"archive identity")
        archive={ (x["member"],x["offset"]):x for x in m["bntx"]};seen=set();proofs=[]
        for label,leaf in nested_files(original,r["archive"]["path"],af):
            for offset,bn in ([(0,leaf)] if af.detect(leaf)=="bntx" else list(valid_bntx_slices(leaf))):
                key=(label,offset);entry=archive[key];seen.add(key)
                require(sha(bn)==entry["bntx_sha256"],"BNTX identity")
                ts=parse_bntx(bn);require(ts==entry["native_textures"],"BRTI scope")
                full=defaultdict(list)
                for png in entry["pngs"]:
                    full[rgba(checked(root,png))].append(png)
                observed=Counter();group=[];counts["expected_textures"]+=len(ts)
                for t in ts:
                    rec={"name":t["name"],"index":t["index"],"member":label,"offset":offset,"bntx_sha256":sha(bn),"verified":False}
                    group.append(rec)
                    try:
                        probe=isolate(bn,t["index"]);single=parse_bntx(probe)
                        require(len(single)==1 and {k:v for k,v in single[0].items() if k!="index"}=={k:v for k,v in t.items() if k!="index"},"isolated BRTI identity")
                        with tempfile.TemporaryDirectory() as td:
                            out=convert(a.wimgt.resolve(),probe,Path(td),180)
                            require(len(out)==1,"isolated decoder emitted multiple PNGs")
                            pixels=rgba(out[0][0].read_bytes())
                        require(pixels[:2]==(t["width"],t["height"]),"isolated dimensions")
                        require(pixels in full,"isolated pixels absent from full decode")
                        observed[pixels]+=1
                        rec.update(probe_sha256=sha(probe),rgba_sha256=pixels[2],full_decode_matches=full[pixels])
                    except Exception as e:
                        rec["error"]=str(e);errors.append({"item_id":item,"name":t["name"],"error":str(e)})
                # Every native entry must participate in a complete multiset proof.
                complete=observed==Counter({key:len(values) for key,values in full.items()}) and all("rgba_sha256" in v for v in group)
                if complete:
                    for rec in group:
                        rec["verified"]=True;counts["verified_textures"]+=1
                    counts["verified_bntx_groups"]+=1
                else:counts["unverified_bntx_groups"]+=1
                proofs.extend(group)
        require(seen==set(archive),"archive group coverage")
        if proofs and all(p["verified"] for p in proofs):counts["fully_verified_items"]+=1
        records.append({"item_id":item,"texture_proofs":proofs})
    require(counts["expected_textures"]==550,"full scope")
    result={"schema":"acnh-npc-outfit-isolated-brti-proof-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"summary":dict(counts),"errors":errors,"records":records,"native_runtime_binding_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k not in ("errors","records")},ensure_ascii=True))
    print("ISOLATED_BRTI_ERRORS",json.dumps(errors[:12],ensure_ascii=True))
    require(counts["verified_textures"]==550 and counts["fully_verified_items"]==165,"isolated BRTI proof incomplete")
if __name__=="__main__":main()
