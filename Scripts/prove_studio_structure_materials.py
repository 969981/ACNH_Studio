#!/usr/bin/env python3
"""Prove original structure texture pixels, audit missing dependencies, and pack
only completely resolved models. Never synthesize a missing texture."""
import argparse,json,subprocess
from pathlib import Path
from collections import Counter,defaultdict
from urllib.parse import urlsplit,unquote
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,valid_bntx_slices,parse_bntx,MAX_SIZE
from prove_studio_model_materials import prove_group,pack_model
from audit_npc_outfit_shared_models import checked,glb_parts,texture_slots
from audit_studio_structure_resources import sha,blob_sha,TARGET
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require
from acnh303_media_l3 import validate_glb

def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","native","internal","geometry","wimgt","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();dst=a.output.resolve();dst.mkdir(parents=True,exist_ok=True)
    require(not dst.is_relative_to(a.upstream.resolve()) and not dst.is_relative_to(a.geometry.resolve()),"derived output")
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    def read(path,schema):
        b=path.read_bytes();m=json.loads(b)
        require(m["schema"]==schema and m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM,"manifest identity")
        return m,sha(b)
    n,nh=read(a.native,"acnh-studio-structure-native-fmdl-v1")
    i,ih=read(a.internal,"acnh-studio-structure-internal-variants-v1")
    g,gh=read(a.geometry/"manifest.json","acnh-studio-structure-isolated-geometry-v1")
    require(g["native_manifest_sha256"]==nh and n["internal_sha256"]==ih,"evidence chain")
    require(g["summary"]["converted"]==56 and g["summary"]["control_equal"]==10 and g["summary"]["errors"]==0,"accepted geometry")
    require(n["summary"]["native_snow_references"]==55 and len(n["variant_coverage"])==56,"native scope")
    models={(r["item_id"],r["name"]):r["native_fmdl"][0] for r in n["variant_coverage"]}
    archives={(r["archive"]["path"],r["archive"]["git_blob"]):r for r in i["archives"]}
    require(len(archives)==17,"archive scope")
    cache={};counts=Counter();rows=[];errors=[];missing_names=Counter();missing_roles=Counter();total=0
    for r in g["records"]:
        item=r["item_id"];name=r["name"];native=models[(item,name)];key=(r["source_archive"],r["git_blob"])
        require(native["archive"]==key[0] and native["bfres_sha256"]==r["source_bfres_sha256"] and native["header_offset"]==r["source_fmdl_offset"],"exact model chain")
        if key not in cache:
            src=archives[key];data=git("show",UPSTREAM+":"+key[0])
            require(len(data)<=MAX_SIZE and blob_sha(data)==key[1] and sha(data)==src["archive_sha256"],"original archive identity")
            expected={(x["member"],x["offset"]):x for x in src["bntx"]};seen=set();index=defaultdict(list);proof_errors=[]
            for member,leaf in nested_files(data,key[0],af):
                for off,bn in ([(0,leaf)] if af.detect(leaf)=="bntx" else valid_bntx_slices(leaf)):
                    k=(member,off);require(k in expected and k not in seen,"BNTX identity");seen.add(k)
                    e=expected[k];require(sha(bn)==e["bntx_sha256"],"BNTX digest")
                    counts["expected_textures"]+=len(e["textures"])
                    try:
                        proof=prove_group(bn,e["textures"],a.wimgt.resolve())
                        counts["proven_textures"]+=len(proof);counts["proven_groups"]+=1
                        for t,payload,pixels,probe_sha in proof:
                            digest=sha(payload);rel=f"pixels/{digest}.png";p=dst/rel;p.parent.mkdir(parents=True,exist_ok=True)
                            if not p.exists():p.write_bytes(payload)
                            require(sha(p.read_bytes())==digest,"pixel readback")
                            index[t["name"]].append(({"brti_name":t["name"],"brti_index":t["index"],"member":member,"offset":off,"bntx_sha256":sha(bn),"probe_sha256":probe_sha,"png_sha256":digest,"rgba_sha256":pixels,"png_path":rel},payload))
                    except Exception as exc:proof_errors.append({"member":member,"offset":off,"error":str(exc)})
            require(seen==set(expected),"original BNTX coverage")
            cache[key]=(index,proof_errors)
        index,proof_errors=cache[key]
        original=checked(a.geometry.resolve(),r);doc,_=glb_parts(original)
        native_names={x for m in native["materials"] for x in m["texture_names"]}
        by_image=defaultdict(list)
        for mi,m in enumerate(doc.get("materials",[])):
            for role,ti in texture_slots(m):
                require(0<=ti<len(doc["textures"]),"slot texture index")
                source=doc["textures"][ti].get("source")
                require(isinstance(source,int) and 0<=source<len(doc.get("images",[])),"slot image index")
                by_image[source].append({"material_index":mi,"material_name":m.get("name"),"role":role,"texture_index":ti})
        rec={"item_id":item,"name":name,"source_archive":key[0],"git_blob":key[1],"source_bfres_sha256":native["bfres_sha256"],"source_fmdl_offset":native["header_offset"],"source_glb_sha256":sha(original),"exact_glb_name":r["exact_glb_name"],"native_texture_names":sorted(native_names),"texture_proof_errors":proof_errors,"native_material_binding_verified":False,"runtime_verified":False}
        try:
            # Keep only name candidates explicitly referenced by the selected
            # original FMAT array, even if another model shares the archive.
            filtered={k:v for k,v in index.items() if k in native_names}
            packed,images,missing,slots=pack_model(original,filtered)
            for image in missing:
                uri=image.get("uri","");tname=Path(unquote(urlsplit(uri).path)).stem
                roles=by_image[image["index"]]
                image.update(texture_name=tname,native_reference=tname in native_names,slots=roles)
                missing_names[tname or "(embedded)"]+=1
                for slot in roles:missing_roles[slot["role"]]+=1
            rec.update(images=images,unresolved=missing,material_slots=slots)
            counts["input_models"]+=1
            if packed is None or proof_errors:
                counts["blocked_models"]+=1
                counts["unresolved_images"]+=len(missing)
                if missing and all(x["texture_name"]==TARGET for x in missing) and not proof_errors:
                    counts["snow_only_blocked_models"]+=1
                    if all(x["native_reference"] and x["slots"] and all(y["role"]=="material.normalTexture" for y in x["slots"]) for x in missing):counts["snow_only_normal_slot_models"]+=1
                rec["status"]="blocked"
            else:
                kind="textured" if images and slots else "geometry_only"
                rel=f"models/{item}/{name}.glb";p=dst/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(packed);total+=len(packed)
                require(total<=1024**3 and sha(p.read_bytes())==sha(packed),"output readback")
                meta=validate_glb(p)
                rec.update(status=kind,packed={"path":rel,"sha256":sha(packed),"metadata":meta},geometry_bytes_unchanged=True)
                counts[kind+"_models"]+=1
        except Exception as exc:
            errors.append({"item_id":item,"name":name,"error":str(exc)});rec.update(status="error",error=str(exc));counts["packing_errors"]+=1
        rows.append(rec)
    require(len(rows)==56 and len({(r["item_id"],r["name"]) for r in rows})==56,"variant accounting")
    states=Counter(r["status"] for r in rows)
    result={"schema":"acnh-studio-structure-material-proof-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"input_sha256":{"native":nh,"internal":ih,"geometry":gh},"summary":{"attempted":56,"unique_archives":len(cache),"unique_pngs":len(list((dst/"pixels").glob("*.png"))),"packed_bytes":total,**dict(counts),"states":dict(states),"errors":len(errors)},"missing_texture_names":dict(missing_names),"missing_slot_roles":dict(missing_roles),"records":rows,"errors":errors,"native_material_binding_verified":False,"runtime_verified":False}
    (dst/"manifest.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_STRUCTURE_MATERIAL_PROOF",json.dumps(result["summary"]))
    print("STUDIO_STRUCTURE_MATERIAL_MISSING",json.dumps({"names":result["missing_texture_names"],"roles":result["missing_slot_roles"]}))
    print("STUDIO_STRUCTURE_MATERIAL_ERRORS",json.dumps(errors[:20]))
if __name__=="__main__":main()
