#!/usr/bin/env python3
"""Verify actual native FMDL array entries, FMAT references and export coverage.
Names are not accepted merely because they occur in an original string pool.
"""
import argparse,json,hashlib,subprocess,struct,sys
from collections import Counter,defaultdict
from pathlib import Path
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,MAX_SIZE
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require
from audit_studio_structure_resources import sha,blob_sha,TARGET
from audit_npc_outfit_shared_models import checked,glb_parts

def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","internal","geometry","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    # Use the original pinned upstream v9 parser, not a guessed structure stride.
    parser_path="Scripts/acnh303_round47_cedar_fmat.py"
    parser_bytes=git("show",UPSTREAM+":"+parser_path)
    require((a.upstream/parser_path).read_bytes()==parser_bytes,"parser bytes")
    sys.path.append(str(a.upstream.resolve()/"Scripts"))
    from acnh303_round47_cedar_fmat import parse_fres,u16,u32,u64,nw_name,bounds
    raw=a.internal.read_bytes();src=json.loads(raw)
    require(src["schema"]=="acnh-studio-structure-internal-variants-v1" and src["source_sha256"]==BASELINE and src["upstream_commit"]==UPSTREAM,"internal source")
    require(src["summary"]["bridge_bfres_exact_name"]==48 and src["summary"]["slope_bfres_exact_name"]==8 and src["summary"]["errors"]==0,"accepted exact name partition")
    gb=(a.geometry/"manifest.json").read_bytes();geo=json.loads(gb)
    require(sha(gb)==src["input_sha256"]["geometry"] and geo["schema"]=="acnh-studio-model-geometry-pilot-v1","geometry chain")
    geom={r["item"]["item_id"]:r for r in geo["records"] if r["scope"]=="remaining_gap"}
    expected={r["item_id"]:{v["model_name"] for v in r["variants"]} for r in src["records"]}
    require(len(expected)==16 and sum(map(len,expected.values()))==56,"expected variant scope")
    counts=Counter();errors=[];rows=[];models_by_item=defaultdict(list)
    for arc in src["archives"]:
        item=arc["item_id"];path=arc["archive"]["path"];blob=arc["archive"]["git_blob"]
        try:
            data=git("show",UPSTREAM+":"+path)
            require(len(data)<=MAX_SIZE and blob_sha(data)==blob and sha(data)==arc["archive_sha256"],"original archive identity")
            for member,leaf in nested_files(data,path,af):
                if af.detect(leaf)!="bfres":continue
                expected_leaf=next((r for r in arc["leaves"] if r["member"]==member and r["sha256"]==sha(leaf)),None)
                require(expected_leaf is not None,"original BFRES leaf identity")
                try:
                    require(u32(leaf,8)==0x90000,"unsupported FRES version")
                    n=u16(leaf,0xdc);ptr=u64(leaf,0x28);dictionary=u64(leaf,0x30)
                    if n==0:
                        rows.append({"item_id":item,"archive":path,"member":member,"bfres_sha256":sha(leaf),"model_count":0,"models":[]});counts["zero_model_members"]+=1;continue
                    parsed=parse_fres(leaf)
                    require(parsed["status"]=="STRUCTURAL_FMDL_FMAT_SHADERPARAM_READ" and parsed["model_count"]==n and len(parsed["models"])==n,"native model array")
                    if dictionary:bounds(leaf,dictionary,4,"model dictionary header")
                    models=[];seen=set()
                    for m in parsed["models"]:
                        name=m["model_name"]
                        require(isinstance(name,str) and name and name not in seen,"unique FMDL name in member");seen.add(name)
                        require(m["model_header_offset"]==ptr+m["model_index"]*0x78,"FMDL array offset")
                        materials=[]
                        for mat in m["materials"]:
                            base=mat["header_offset"]+8
                            bounds(leaf,base+0x94,2,"texture and sampler counts")
                            nt,ns=struct.unpack_from("BB",leaf,base+0x94)
                            require(nt<=64 and ns<=64,"bounded FMAT refs")
                            refs=u64(leaf,base+0x28)
                            if nt:bounds(leaf,refs,nt*8,"FMAT texture name pointer array")
                            names=[nw_name(leaf,u64(leaf,refs+8*i)) for i in range(nt)]
                            require(all(isinstance(x,str) and x for x in names),"texture reference name")
                            materials.append({"name":mat["name"],"header_offset":mat["header_offset"],"texture_names":names,"sampler_count":ns,"texture_reference_array_offset":refs,"shader_parameter_names":[x["name"] for x in mat["shader_params"]]})
                            counts["native_materials"]+=1;counts["native_texture_references"]+=nt
                            counts["native_snow_references"]+=names.count(TARGET)
                        row={"name":name,"model_index":m["model_index"],"header_offset":m["model_header_offset"],"material_count":m["material_count"],"materials":materials,"exact_parameter_variant":name in expected[item]}
                        models.append(row);models_by_item[item].append({"archive":path,"member":member,"bfres_sha256":sha(leaf),**row})
                    rows.append({"item_id":item,"archive":path,"member":member,"bfres_sha256":sha(leaf),"model_count":n,"model_array_pointer":ptr,"model_dictionary_pointer":dictionary,"model_dictionary_magic":leaf[dictionary:dictionary+4].hex() if dictionary else None,"models":models})
                    counts["parsed_model_members"]+=1;counts["native_model_entries"]+=n
                except Exception as e:errors.append({"item_id":item,"archive":path,"member":member,"error":str(e)})
            counts["archives_read"]+=1
        except Exception as e:errors.append({"item_id":item,"archive":path,"error":str(e)})
    coverage=[]
    for item,names in sorted(expected.items()):
        available=models_by_item[item];exported=defaultdict(list)
        for g in geom.get(item,{}).get("geometry",[]):
            try:
                b=checked(a.geometry.resolve(),g);doc,_=glb_parts(b)
                for category in ("nodes","meshes","scenes"):
                    for i,row in enumerate(doc.get(category,[])):
                        if isinstance(row.get("name"),str):exported[row["name"]].append({"kind":category,"index":i,"glb_sha256":sha(b)})
            except Exception as e:errors.append({"item_id":item,"glb":g["path"],"error":str(e)})
        for name in sorted(names):
            native=[x for x in available if x["name"]==name];glb=exported[name]
            prefix="bridge" if item>=5912 else "slope"
            counts[prefix+"_parameter_variants"]+=1
            counts[prefix+"_native_model_matches"]+=bool(native)
            counts[prefix+"_unique_native_models"]+=len(native)==1
            counts[prefix+"_exported_model_names"]+=bool(glb)
            counts[prefix+"_native_not_exported"]+=bool(native) and not bool(glb)
            coverage.append({"item_id":item,"name":name,"native_fmdl":native,"existing_glb_exact_names":glb,"runtime_binding_verified":False})
    require(counts["bridge_parameter_variants"]==48 and counts["slope_parameter_variants"]==8,"variant accounting")
    result={"schema":"acnh-studio-structure-native-fmdl-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"parser_sha256":sha(parser_bytes),"internal_sha256":sha(raw),"geometry_sha256":sha(gb),"summary":{**dict(counts),"errors":len(errors)},"variant_coverage":coverage,"members":rows,"errors":errors,"native_runtime_binding_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_STRUCTURE_NATIVE_FMDL",json.dumps(result["summary"]))
    print("STUDIO_STRUCTURE_NATIVE_FMDL_DETAILS",json.dumps([{"item_id":r["item_id"],"name":r["name"],"native":len(r["native_fmdl"]),"exported":len(r["existing_glb_exact_names"])} for r in coverage]))
    print("STUDIO_STRUCTURE_NATIVE_FMDL_ERRORS",json.dumps(errors[:20],ensure_ascii=True))
if __name__=="__main__":main()
