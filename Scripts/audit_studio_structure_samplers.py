#!/usr/bin/env python3
"""Compare native FMAT sampler dictionaries and shader assignments to GLB slots.
Array order is evidence, not proof of runtime GPU texture binding.
"""
import argparse,json,subprocess,sys
from collections import Counter,defaultdict
from pathlib import Path
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,MAX_SIZE
from audit_studio_structure_resources import sha,blob_sha,TARGET
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require
from audit_npc_outfit_shared_models import checked,glb_parts,texture_slots
from urllib.parse import urlsplit,unquote

def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","native","geometry","materials","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    sys.path.append(str(a.upstream.resolve()/"Scripts"))
    from acnh303_parasol_shader_evidence import unpack,u64,name,shader,sampler_records
    from acnh303_round47_cedar_fmat import parse_fres
    def read(path,schema):
        b=path.read_bytes();m=json.loads(b)
        require(m["schema"]==schema and m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM,"manifest identity")
        return m,sha(b)
    native,nh=read(a.native,"acnh-studio-structure-native-fmdl-v1")
    geo,gh=read(a.geometry/"manifest.json","acnh-studio-structure-isolated-geometry-v1")
    mat,mh=read(a.materials,"acnh-studio-structure-material-proof-v1")
    require(mat["input_sha256"]["native"]==nh and mat["input_sha256"]["geometry"]==gh and geo["native_manifest_sha256"]==nh,"source chain")
    require(mat["summary"]["blocked_models"]==56 and mat["summary"]["snow_only_blocked_models"]==55 and mat["summary"]["proven_textures"]==49,"accepted material scope")
    require(mat["missing_texture_names"][TARGET]==175 and len(native["variant_coverage"])==56,"accepted native scope")
    geometries={(r["item_id"],r["name"]):r for r in geo["records"]}
    materials={(r["item_id"],r["name"]):r for r in mat["records"]}
    cache={};counts=Counter();rows=[];errors=[];snow_pairs=Counter();shader_groups=Counter();roles=Counter()
    for v in native["variant_coverage"]:
        item=v["item_id"];model=v["name"];n=v["native_fmdl"][0];key=(n["archive"],n["member"],n["bfres_sha256"])
        if key not in cache:
            path,member,digest=key
            info=git("ls-tree",UPSTREAM,"--",path).decode().strip()
            header,actual=info.split("\t",1);blob=header.split()[2]
            require(actual==path,"archive path")
            raw=git("show",UPSTREAM+":"+path)
            require(len(raw)<=MAX_SIZE and blob_sha(raw)==blob,"archive blob identity")
            leaves=[b for label,b in nested_files(raw,path,af) if label==member and sha(b)==digest]
            require(len(leaves)==1,"exact original BFRES member")
            cache[key]=leaves[0]
        b=cache[key];native_rows=[]
        for m in n["materials"]:
            try:
                base=m["header_offset"]+8
                require(b[base-8:base-4]==b"FMAT" and name(b,u64(b,base))==m["name"],"FMAT identity")
                nt,ns,np,volatile,size,raw_size=unpack(b,base+0x94,"BBHHHH")
                require(nt==len(m["texture_names"]) and ns==m["sampler_count"] and nt<=64 and ns<=64,"native count identity")
                refs=u64(b,base+0x28)
                tex=[name(b,u64(b,refs+8*i)) for i in range(nt)]
                require(tex==m["texture_names"],"native texture array identity")
                samplers=sampler_records(b,base,ns)
                assign=shader(b,u64(b,base+0x18))
                require(len(samplers)==ns,"sampler array")
                shader_groups[(assign["archive"],assign["model"])]+=1
                pairs=[]
                if nt==ns:
                    for t,s in zip(tex,samplers):
                        # Preserve both assignment columns; direction is not assumed.
                        assignments=[x for x in assign["sampler_assignments"] if s["name"] in (x["key"],x["value"])]
                        row={"texture":t,"sampler_index":s["index"],"sampler":s["name"],"shader_assignments":assignments}
                        pairs.append(row)
                        if t==TARGET:
                            counts["snow_order_candidates"]+=1
                            snow_pairs[(s["name"],json.dumps(assignments,sort_keys=True))]+=1
                    counts["equal_count_materials"]+=1
                counts["native_materials_parsed"]+=1
                counts["native_snow_references"]+=tex.count(TARGET)
                native_rows.append({"name":m["name"],"header_offset":m["header_offset"],"texture_names":tex,"samplers":samplers,"shader_assign":assign,"array_order_candidates":pairs,"native_runtime_binding_verified":False})
            except Exception as exc:errors.append({"item_id":item,"model":model,"material":m["name"],"error":str(exc)})
        g=geometries[(item,model)];mr=materials[(item,model)]
        raw=checked(a.geometry.resolve(),g);require(sha(raw)==mr["source_glb_sha256"],"GLB proof identity")
        doc,_=glb_parts(raw)
        slots=[]
        for mi,m in enumerate(doc.get("materials",[])):
            mn=m.get("name")
            exact=[x for x in native_rows if x["name"]==mn]
            for role,ti in texture_slots(m):
                require(0<=ti<len(doc["textures"]),"texture index")
                ii=doc["textures"][ti].get("source")
                require(type(ii) is int and 0<=ii<len(doc.get("images",[])),"image index")
                im=doc["images"][ii];uri=im.get("uri","");tn=Path(unquote(urlsplit(uri).path)).stem
                candidates=[{"native_material":x["name"],**q} for x in exact for q in x["array_order_candidates"] if q["texture"]==tn]
                slots.append({"material_index":mi,"material_name":mn,"role":role,"image_index":ii,"uri":uri,"texture_name":tn,"exact_native_material_count":len(exact),"native_order_candidates":candidates})
                if tn==TARGET:
                    counts["glb_snow_slots"]+=1;roles[role]+=1
                    counts["glb_snow_slots_exact_material"]+=len(exact)==1
                    counts["glb_snow_slots_order_candidate"]+=bool(candidates)
        # Account for every missing image, including unused images, separately.
        unresolved=[]
        for x in mr["unresolved"]:
            linked=[s for s in slots if s["image_index"]==x["index"]]
            if x["texture_name"]==TARGET:
                counts["snow_missing_images"]+=1
                counts["snow_unused_images"]+=not bool(linked)
            unresolved.append({"image_index":x["index"],"texture_name":x["texture_name"],"slots":linked})
        rows.append({"item_id":item,"name":model,"source_glb_sha256":sha(raw),"native_materials":native_rows,"glb_slots":slots,"unresolved_images":unresolved,"runtime_binding_verified":False})
    require(len(rows)==56 and counts["snow_missing_images"]==175,"missing image accounting")
    result={"schema":"acnh-studio-structure-sampler-audit-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"input_sha256":{"native":nh,"geometry":gh,"materials":mh},"summary":{"models":56,**dict(counts),"errors":len(errors)},"snow_sampler_candidates":[{"sampler":s,"assignments":json.loads(x),"count":c} for (s,x),c in snow_pairs.items()],"shader_groups":[{"archive":a,"model":m,"count":c} for (a,m),c in shader_groups.items()],"glb_snow_roles":dict(roles),"records":rows,"errors":errors,"native_runtime_binding_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_STRUCTURE_SAMPLER_AUDIT",json.dumps(result["summary"]))
    print("STUDIO_STRUCTURE_SNOW_SAMPLERS",json.dumps(result["snow_sampler_candidates"]))
    print("STUDIO_STRUCTURE_SHADER_GROUPS",json.dumps(result["shader_groups"]))
    print("STUDIO_STRUCTURE_SNOW_GLB_ROLES",json.dumps(result["glb_snow_roles"]))
    print("STUDIO_STRUCTURE_SAMPLER_ERRORS",json.dumps(errors[:20]))
if __name__=="__main__":main()
