#!/usr/bin/env python3
"""Recover native structure render states and primitive/material partitions.
Snow-only sampler evidence is not a proof that a surface may be removed.
No GLB edits, no generated textures, no runtime shader claims.
"""
import argparse,json,subprocess,sys
from collections import Counter,defaultdict
from pathlib import Path
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,MAX_SIZE
from audit_studio_structure_resources import sha,blob_sha,TARGET
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require
from audit_npc_outfit_shared_models import checked,glb_parts

def classify(row):
    pairs=row["array_order_candidates"]
    a=[p for p in pairs if p["sampler"]=="_a0" and {"key":"_a0","value":"_a0"} in p["shader_assignments"]]
    n=[p for p in pairs if p["texture"]==TARGET and p["sampler"]=="_n0" and {"key":"_n0","value":"_n0"} in p["shader_assignments"]]
    if len(a)==1 and a[0]["texture"]!=TARGET:return "unique_a0",a[0]["texture"]
    if not a and len(n)==1 and row["texture_names"]==[TARGET]:return "snow_only_n0",None
    if not a and n:return "snow_with_other_refs",None
    return "other_or_ambiguous",None

def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","native","geometry","samplers","materials","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    sys.path.append(str(a.upstream.resolve()/"Scripts"))
    from acnh303_park_uber_renderinfo import render_infos
    from acnh303_parasol_shader_evidence import unpack,params
    def read(path,schema):
        b=path.read_bytes();m=json.loads(b)
        require(m["schema"]==schema and m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM,"manifest identity")
        return m,sha(b)
    native,nh=read(a.native,"acnh-studio-structure-native-fmdl-v1")
    geo,gh=read(a.geometry/"manifest.json","acnh-studio-structure-isolated-geometry-v1")
    sam,sh=read(a.samplers,"acnh-studio-structure-sampler-audit-v1")
    mat,mh=read(a.materials,"acnh-studio-structure-material-proof-v1")
    require(sam["input_sha256"]=={"native":nh,"geometry":gh,"materials":mh} and geo["native_manifest_sha256"]==nh,"source chain")
    require(sam["summary"]["native_materials_parsed"]==115 and sam["summary"]["native_snow_references"]==55 and sam["summary"]["errors"]==0,"accepted sampler scope")
    require(mat["summary"]["snow_only_blocked_models"]==55 and geo["summary"]["converted"]==56,"accepted geometry/material scope")
    g={(r["item_id"],r["name"]):r for r in geo["records"]}
    s={(r["item_id"],r["name"]):r for r in sam["records"]}
    m={(r["item_id"],r["name"]):r for r in mat["records"]}
    require(len(g)==len(s)==len(m)==56 and set(g)==set(s)==set(m),"model identity")
    cache={};counts=Counter();native_classes=Counter();state_counts=Counter();usage_counts=Counter();profiles=Counter();rows=[];errors=[]
    for v in native["variant_coverage"]:
        key=(v["item_id"],v["name"]);n=v["native_fmdl"][0];path=n["archive"];member=n["member"];digest=n["bfres_sha256"]
        ck=(path,member,digest)
        if ck not in cache:
            line=git("ls-tree",UPSTREAM,"--",path).decode().strip()
            meta,actual=line.split("\t",1);blob=meta.split()[2]
            require(actual==path,"original path")
            raw=git("show",UPSTREAM+":"+path)
            require(len(raw)<=MAX_SIZE and blob_sha(raw)==blob,"original git blob")
            leaves=[b for label,b in nested_files(raw,path,af) if label==member and sha(b)==digest]
            require(len(leaves)==1,"original BFRES identity");cache[ck]=leaves[0]
        b=cache[ck];native_rows=[]
        expected={x["header_offset"]:x for x in n["materials"]}
        for r in s[key]["native_materials"]:
            try:
                offset=r["header_offset"]
                require(offset in expected and expected[offset]["name"]==r["name"] and expected[offset]["texture_names"]==r["texture_names"],"FMAT source identity")
                cls,tex=classify(r)
                ri=render_infos(b,{"offset":offset})
                values={x["name"]:x["values"] for x in ri}
                require(len(values)==len(ri),"unique RenderInfo keys")
                base=offset+8;nt,ns,np,volatile,size,raw_size=unpack(b,base+0x94,"BBHHHH")
                pr=params(b,base,np,size)
                options={x["key"]:x["value"] for x in r["shader_assign"]["options"]}
                require(len(options)==len(r["shader_assign"]["options"]),"unique shader options")
                mode=values.get("gsys_render_state_mode",[])
                native_classes[cls]+=1;counts["native_materials"]+=1
                state_counts[(cls,json.dumps(mode))]+=1
                counts["render_info_records"]+=len(ri);counts["shader_param_records"]+=len(pr)
                relevant={k:x for k,x in options.items() if any(t in k.lower() for t in ("snow","alpha","opacity","albedo","normal","decal","blend","layer"))}
                profile={"class":cls,"mode":mode,"render_info":{k:x for k,x in values.items() if any(t in k.lower() for t in ("alpha","depth","blend","polygon","display_face","render_state"))},"options":relevant,"samplers":[p["sampler"] for p in r["array_order_candidates"]]}
                profiles[json.dumps(profile,sort_keys=True)]+=1
                native_rows.append({"name":r["name"],"offset":offset,"classification":cls,"a0_texture":tex,"render_infos":ri,"shader_params":pr,"shader_options":options,"texture_names":r["texture_names"],"sampler_candidates":r["array_order_candidates"],"profile":profile})
            except Exception as exc:errors.append({"item_id":key[0],"name":key[1],"material":r["name"],"error":str(exc)})
        require(len(native_rows)+sum(e["item_id"]==key[0] and e["name"]==key[1] for e in errors)==len(s[key]["native_materials"]),"material accounting")
        glb=checked(a.geometry.resolve(),g[key]);require(sha(glb)==s[key]["source_glb_sha256"]==m[key]["source_glb_sha256"],"geometry chain")
        doc,_=glb_parts(glb);byname=defaultdict(list)
        for r in native_rows:byname[r["name"]].append(r)
        use=defaultdict(list)
        for mi,mesh in enumerate(doc.get("meshes",[])):
            for pi,p in enumerate(mesh.get("primitives",[])):
                material=p.get("material")
                require(type(material) is int and 0<=material<len(doc.get("materials",[])),"primitive material")
                idx=p.get("indices");pos=p.get("attributes",{}).get("POSITION")
                require(type(pos) is int and 0<=pos<len(doc["accessors"]),"position accessor")
                vertices=doc["accessors"][pos]["count"]
                elements=vertices if idx is None else doc["accessors"][idx]["count"]
                use[material].append({"mesh_index":mi,"primitive_index":pi,"position_count":vertices,"element_count":elements,"mode":p.get("mode",4),"uv0":"TEXCOORD_0" in p.get("attributes",{})})
        used=[];classes=set()
        for mi,primitives in sorted(use.items()):
            gm=doc["materials"][mi];matches=byname[gm.get("name")]
            cls=matches[0]["classification"] if len(matches)==1 else "unmatched_or_ambiguous"
            classes.add(cls);usage_counts[cls]+=len(primitives)
            counts["used_glb_material_slots"]+=1;counts["primitives"]+=len(primitives)
            used.append({"glb_material_index":mi,"name":gm.get("name"),"classification":cls,"native_offsets":[r["offset"] for r in matches],"primitives":primitives,"glb_alpha_mode":gm.get("alphaMode","OPAQUE")})
        counts["models_with_a0"]+=("unique_a0" in classes)
        counts["models_with_snow_only_layer"]+=("snow_only_n0" in classes)
        counts["models_only_a0_and_snow"]+=bool(classes) and classes<={"unique_a0","snow_only_n0"} and "unique_a0" in classes and "snow_only_n0" in classes
        rows.append({"item_id":key[0],"name":key[1],"source_glb_sha256":sha(glb),"native_materials":native_rows,"used_glb_materials":used,"classifications":sorted(classes),"runtime_layer_removal_verified":False})
    require(len(rows)==56 and counts["native_materials"]+len(errors)==115,"native material accounting")
    result={"schema":"acnh-studio-structure-layer-audit-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"input_sha256":{"native":nh,"geometry":gh,"samplers":sh,"materials":mh},"summary":{"models":56,**dict(counts),"errors":len(errors)},"native_classes":dict(native_classes),"primitive_classes":dict(usage_counts),"render_state_classes":[{"classification":k,"mode":json.loads(v),"count":n} for (k,v),n in sorted(state_counts.items())],"profiles":[{"profile":json.loads(k),"count":v} for k,v in sorted(profiles.items())],"records":rows,"errors":errors,"native_runtime_binding_verified":False,"runtime_layer_removal_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_STRUCTURE_LAYER_AUDIT",json.dumps(result["summary"]))
    print("STUDIO_STRUCTURE_LAYER_CLASSES",json.dumps({"native":result["native_classes"],"primitive":result["primitive_classes"],"render_states":result["render_state_classes"]}))
    print("STUDIO_STRUCTURE_LAYER_PROFILES",json.dumps(result["profiles"])[:24000])
    print("STUDIO_STRUCTURE_LAYER_ERRORS",json.dumps(errors[:20]))
if __name__=="__main__":main()
