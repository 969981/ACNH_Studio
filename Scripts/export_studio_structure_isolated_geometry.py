#!/usr/bin/env python3
"""Experimental one-FMDL probe on temporary BFRES copies, never original assets.

Validate original array/dictionary names and use an observed singleton dictionary
template. Only routing bytes may change. Geometry export and exact output names
are reported separately; no material or runtime equivalence is claimed.
"""
import argparse,json,subprocess,struct,sys,tempfile
from collections import Counter,defaultdict
from pathlib import Path
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,MAX_SIZE
from audit_studio_structure_resources import sha,blob_sha
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require
from audit_npc_outfit_shared_models import checked,glb_parts
from acnh303_media_l3 import validate_glb

def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","native","geometry","wmdlt","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();dst=a.output.resolve();dst.mkdir(parents=True,exist_ok=True)
    require(not dst.is_relative_to(a.upstream.resolve()),"derived output only")
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    sys.path.append(str(a.upstream.resolve()/"Scripts"))
    from acnh303_round47_cedar_fmat import parse_fres,u16,u32,u64,bounds
    from acnh303_round20_fres_arrays import decode_dictionary
    raw=a.native.read_bytes();src=json.loads(raw)
    s=src["summary"]
    require(src["schema"]=="acnh-studio-structure-native-fmdl-v1" and src["source_sha256"]==BASELINE and src["upstream_commit"]==UPSTREAM,"native proof identity")
    require(s["bridge_unique_native_models"]==48 and s["slope_unique_native_models"]==8 and s["errors"]==0,"accepted native scope")
    gb=(a.geometry/"manifest.json").read_bytes();gm=json.loads(gb)
    require(sha(gb)==src["geometry_sha256"],"geometry proof identity")
    prior={r["item"]["item_id"]:r for r in gm["records"] if r["scope"]=="remaining_gap"}
    targets=src["variant_coverage"]
    require(len(targets)==56 and len({(r["item_id"],r["name"]) for r in targets})==56 and all(len(r["native_fmdl"])==1 for r in targets),"exact variant scope")
    members={(r["archive"],r["member"],r["bfres_sha256"]):r for r in src["members"] if r["model_count"]}
    groups=defaultdict(list)
    for r in targets:
        n=r["native_fmdl"][0];groups[(n["archive"],n["member"],n["bfres_sha256"])].append(r)
    def leaf_for(key):
        path,member,digest=key
        info=git("ls-tree",UPSTREAM,"--",path).decode().strip()
        meta,actual=info.split("\t",1);blob=meta.split()[2]
        require(actual==path,"tree path")
        archive=git("show",UPSTREAM+":"+path)
        require(len(archive)<=MAX_SIZE and blob_sha(archive)==blob,"original archive blob")
        leaves=[leaf for label,leaf in nested_files(archive,path,af) if label==member and sha(leaf)==digest]
        require(len(leaves)==1,"original member identity")
        return leaves[0],blob
    def native_dictionary(b):
        n=u16(b,0xdc);d=u64(b,0x30)
        require(u32(b,8)==0x90000 and 0<n<=128 and d>0,"FRES model dictionary header")
        bounds(b,d,24+16*n,"dictionary bounds")
        info=decode_dictionary(b,d,n)
        require(info["status"]=="count_and_name_keys_confirmed" and len(info["names"])==n,"native dictionary keys")
        return d,info
    # Obtain control root and one-entry tree topology directly from a real
    # singleton model. Do not copy its pointers into another FRES.
    template=None
    for key in sorted(groups):
        if members[key]["model_count"]!=1:continue
        b,_=leaf_for(key);d,info=native_dictionary(b)
        names=[m["model_name"] for m in parse_fres(b)["models"]]
        require(info["names"]==names,"singleton dictionary/model name")
        template=(b[d+8:d+16],b[d+24:d+32],key)
        break
    require(template is not None,"observed singleton dictionary template")
    root_topology,node_topology,template_key=template
    def isolate(b,target):
        d,info=native_dictionary(b);n=u16(b,0xdc);ptr=u64(b,0x28)
        parsed=parse_fres(b)
        models=parsed["models"];name=target["name"]
        require(len(models)==n and set(info["names"])=={m["model_name"] for m in models},"dictionary/model agreement")
        model=next(m for m in models if m["model_name"]==name)
        require(model["model_header_offset"]==target["header_offset"] and model["model_index"]==target["model_index"],"FMDL original identity")
        if n==1:return b,[]
        idx=info["names"].index(name)+1
        nameptr=u64(b,d+8+idx*16+8)
        probe=bytearray(b)
        patches=[(0x28,struct.pack("<Q",model["model_header_offset"])),(0xdc,struct.pack("<H",1)),(d+4,struct.pack("<I",1)),(d+8,root_topology),(d+24,node_topology),(d+32,struct.pack("<Q",nameptr))]
        allowed=set()
        for off,payload in patches:
            bounds(b,off,len(payload),"probe routing patch")
            require(not allowed.intersection(range(off,off+len(payload))),"overlapping routing patches")
            allowed.update(range(off,off+len(payload)));probe[off:off+len(payload)]=payload
        require(len(probe)==len(b) and all(i in allowed for i,(x,y) in enumerate(zip(b,probe)) if x!=y),"routing-only mutation")
        probe=bytes(probe)
        isolated=parse_fres(probe)
        require(isolated["model_count"]==1 and isolated["models"][0]["model_name"]==name and isolated["models"][0]["model_header_offset"]==model["model_header_offset"],"isolated FMDL name and address")
        require(native_dictionary(probe)[1]["names"]==[name],"isolated dictionary identity")
        require(probe[model["model_header_offset"]:model["model_header_offset"]+0x78]==b[model["model_header_offset"]:model["model_header_offset"]+0x78],"original FMDL header unchanged")
        return probe,[{"offset":off,"original":b[off:off+len(payload)].hex(),"probe":payload.hex()} for off,payload in patches]
    def signature(doc,buf):
        # Name/path-independent comparison of existing decoder output geometry.
        return sha(json.dumps({k:doc.get(k) for k in ("meshes","accessors","bufferViews","nodes","scenes","skins")},sort_keys=True,separators=(",",":")).encode()+buf)
    counts=Counter();records=[];errors=[];total=0
    for key,items in sorted(groups.items()):
        b,blob=leaf_for(key)
        for row in items:
            item=row["item_id"];name=row["name"];target=row["native_fmdl"][0]
            try:
                probe,patches=isolate(b,target);counts["isolated"]+=1
                with tempfile.TemporaryDirectory() as td:
                    t=Path(td);inp=t/"input.bfres";inp.write_bytes(probe)
                    proc=subprocess.run([str(a.wmdlt.resolve()),"DECODE",str(inp),"--dest",str(t/"output.glb")],capture_output=True,text=True,timeout=180)
                    outputs=sorted(t.rglob("*.glb"))
                    require(proc.returncode==0 and len(outputs)==1,"geometry decoder: "+proc.stderr[-1000:]+" outputs="+str(len(outputs)))
                    f=outputs[0];meta=validate_glb(f);data=f.read_bytes();doc,buf=glb_parts(data)
                    require(bool(doc.get("meshes")) and any(m.get("primitives") for m in doc["meshes"]),"nonempty geometry")
                    allnames={x.get("name") for k in ("nodes","meshes","scenes") for x in doc.get(k,[]) if isinstance(x.get("name"),str)}
                    expected_other={r["name"] for r in items if r["name"]!=name}
                    require(not(allnames&expected_other),"unexpected other variant exact output name")
                    exact=name in allnames
                    sig=signature(doc,buf)
                    controls=[]
                    for g in prior.get(item,{}).get("geometry",[]):
                        old=checked(a.geometry.resolve(),g);od,ob=glb_parts(old)
                        oldnames={x.get("name") for k in ("nodes","meshes","scenes") for x in od.get(k,[]) if isinstance(x.get("name"),str)}
                        if name in oldnames:controls.append({"old_glb_sha256":sha(old),"geometry_signature_equal":sig==signature(od,ob)})
                    # Control drift is explicitly reported, never silently accepted
                    # as evidence of identical geometry.
                    rel=f"models/{item}/{name}.glb";require("/" not in name and chr(92) not in name,"model path")
                    out=dst/rel;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(data)
                    total+=len(data);require(total<=1024**3 and sha(out.read_bytes())==sha(data),"output bounds and readback")
                    records.append({"item_id":item,"name":name,"source_archive":key[0],"git_blob":blob,"source_bfres_sha256":key[2],"source_fmdl_offset":target["header_offset"],"probe_sha256":sha(probe),"routing_patches":patches,"path":rel,"sha256":sha(data),"geometry_signature":sig,"metadata":meta,"exact_glb_name":exact,"existing_control_comparisons":controls,"native_material_binding_verified":False,"runtime_verified":False})
                    counts["converted"]+=1;counts["exact_glb_name"]+=exact
                    counts["control_compared"]+=bool(controls)
                    counts["control_equal"]+=bool(controls) and all(c["geometry_signature_equal"] for c in controls)
            except Exception as exc:errors.append({"item_id":item,"name":name,"error":str(exc)})
    require(len(records)+len(errors)==56,"attempt accounting")
    result={"schema":"acnh-studio-structure-isolated-geometry-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"native_manifest_sha256":sha(raw),"singleton_template":{"archive":template_key[0],"member":template_key[1],"bfres_sha256":template_key[2],"root_topology_hex":root_topology.hex(),"node_topology_hex":node_topology.hex()},"summary":{"attempted":56,**dict(counts),"errors":len(errors),"geometry_bytes":total},"records":records,"errors":errors,"native_material_binding_verified":False,"runtime_verified":False}
    (dst/"manifest.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_STRUCTURE_ISOLATED_GEOMETRY",json.dumps(result["summary"]))
    print("STUDIO_STRUCTURE_ISOLATED_ERRORS",json.dumps(errors[:56],ensure_ascii=True))
if __name__=="__main__":main()
