#!/usr/bin/env python3
"""Audit GLB material image bindings and candidate shared geometry for NPC outfits."""
import argparse, base64, hashlib, io, json, struct
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote, urlsplit
from PIL import Image
from build_static_preview_evidence import BASELINE, require
from audit_npc_outfit_model_inventory import UPSTREAM

def sha(b):return hashlib.sha256(b).hexdigest()
def rgba(b):
    with Image.open(io.BytesIO(b)) as im:
        im.load();im=im.convert("RGBA")
        return (im.width,im.height,sha(im.tobytes()))

def checked(root,record):
    p=(root/record["path"]).resolve()
    require(p.is_relative_to(root) and p.is_file(),"invalid media path")
    b=p.read_bytes();require(sha(b)==record["sha256"],"media digest mismatch")
    return b

def glb_parts(b):
    require(len(b)>=20 and struct.unpack_from("<4sII",b)==(b"glTF",2,len(b)),"GLB header")
    chunks={};pos=12
    while pos<len(b):
        n,typ=struct.unpack_from("<I4s",b,pos);pos+=8
        require(pos+n<=len(b) and typ not in chunks,"GLB chunk bounds")
        chunks[typ]=b[pos:pos+n];pos+=n
    require(pos==len(b) and b"JSON" in chunks,"GLB JSON missing")
    return json.loads(chunks[b"JSON"]),chunks.get(b"BIN\0",b"")

def image_bytes(doc,binchunk,im):
    if "bufferView" in im:
        v=doc["bufferViews"][im["bufferView"]];off=v.get("byteOffset",0);n=v["byteLength"]
        require(v["buffer"]==0 and 0<=off<=off+n<=len(binchunk),"GLB image bounds")
        return binchunk[off:off+n]
    uri=im.get("uri","")
    if uri.startswith("data:") and ";base64," in uri:return base64.b64decode(uri.split(",",1)[1],validate=True)
    return None

def texture_slots(mat):
    for section,values in (("pbrMetallicRoughness",mat.get("pbrMetallicRoughness",{})),("material",mat)):
        for key,value in values.items():
            if key.endswith("Texture") and isinstance(value,dict) and isinstance(value.get("index"),int):
                yield section+"."+key,value["index"]

def main():
    p=argparse.ArgumentParser();p.add_argument("--native",type=Path,required=True);p.add_argument("--media",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    root=a.media.resolve();manifest=json.loads((root/"manifest.json").read_text("utf-8"));native=json.loads(a.native.read_text("utf-8"))
    for r in (manifest,native):require(r["source_sha256"]==BASELINE and r["upstream_commit"]==UPSTREAM,"source identity")
    require(len(manifest["records"])==len(native["records"])==165,"outfit scope")
    native_by={r["item"]["item_id"]:r for r in native["records"]}
    owners={};models={};name_index=defaultdict(set);pixel_index=defaultdict(set);counts=Counter();records=[]
    for r in manifest["records"]:
        item=r["item_id"];n=native_by[item];pngs=[];names=set()
        for bn in r["bntx"]:
            names.update(t["name"] for t in bn["native_textures"])
            for png in bn["pngs"]:
                pixels=rgba(checked(root,png))
                require(pixels[:2]==(png["width"],png["height"]),"decoded size mismatch")
                pngs.append({**png,"rgba_sha256":pixels[2]})
        owners[item]={"names":names,"pixels":{p["rgba_sha256"] for p in pngs},"pngs":pngs}
        if any(g["outputs"] for g in r["geometry_attempts"]):
            for name in names:name_index[name].add(item)
            for digest in owners[item]["pixels"]:pixel_index[digest].add(item)
            models[item]=r
    require(len(models)==128 and sum(len(v["pngs"]) for v in owners.values())==550,"media scope")
    for item,r in sorted(models.items()):
        local=defaultdict(list)
        for png in owners[item]["pngs"]:local[png["rgba_sha256"]].append(png["path"])
        for ge in r["geometry_attempts"]:
            for output in ge["outputs"]:
                doc,binchunk=glb_parts(checked(root,output));images=[];slots=[];used=set()
                sidecars={v["uri"]:v for v in output.get("external_images",[])}
                for idx,im in enumerate(doc.get("images",[])):
                    b=image_bytes(doc,binchunk,im)
                    uri=im.get("uri","");resolution="embedded" if b is not None else "unresolved"
                    exact_candidates=[]
                    if b is None and uri:
                        sidecar=sidecars.get(uri,{})
                        if sidecar.get("status")=="decoder_emitted":
                            b=checked(root,sidecar);resolution="decoder_emitted_sidecar"
                        else:
                            parsed=urlsplit(uri);stem=Path(unquote(parsed.path)).stem
                            if not(parsed.scheme or parsed.netloc or parsed.query or parsed.fragment) and stem in owners[item]["names"]:
                                # Require exact BRTI name and exact decoder filename convention,
                                # never choose by dimensions or ordering alone.
                                exact_candidates=[p for p in owners[item]["pngs"]
                                    if stem in p["brti_dimension_candidates"] and
                                    Path(p["decoder_output_name"]).stem in (stem,"decoded."+stem,"decoded_"+stem)]
                                if len(exact_candidates)==1:
                                    b=checked(root,exact_candidates[0]);resolution="exact_name_decoder_candidate"
                    digest=None;matches=[];error=None
                    if b is not None:
                        try:
                            digest=rgba(b)[2];matches=local[digest]
                        except Exception as exc:error=str(exc)
                    images.append({"index":idx,"name":im.get("name"),"uri":uri,"resolution":resolution,"exact_name_candidates":[p["path"] for p in exact_candidates],"rgba_sha256":digest,"same_archive_png_matches":matches,"decode_error":error})
                    counts["image_resolution_"+resolution]+=1
                    counts["glb_images"]+=1
                    if digest:counts["glb_images_decoded"]+=1
                    if matches:counts["glb_images_matching_archive_pixels"]+=1
                for mi,mat in enumerate(doc.get("materials",[])):
                    for role,ti in texture_slots(mat):
                        require(0<=ti<len(doc.get("textures",[])),"texture index bounds")
                        source=doc["textures"][ti].get("source")
                        require(source is None or 0<=source<len(images),"image index bounds")
                        slots.append({"material":mi,"material_name":mat.get("name"),"role":role,"texture":ti,"image":source,"same_archive_png_matches":images[source]["same_archive_png_matches"] if source is not None else []})
                        if source is not None:used.add(source)
                        if source is not None and images[source]["same_archive_png_matches"]:counts["material_slots_with_archive_pixel_match"]+=1
                counts["glb_models"]+=1;counts["glb_material_slots"]+=len(slots)
                if slots:counts["models_with_material_texture_slots"]+=1
                if slots and all(s["same_archive_png_matches"] for s in slots):counts["models_all_slots_match_archive_pixels"]+=1
                records.append({"item_id":item,"glb":output,"images":images,"material_slots":slots,"native_bfres_binding_verified":False})
    gaps=[]
    for item in sorted(set(owners)-set(models)):
        n=native_by[item];v=owners[item];candidates=set()
        for name in v["names"]:candidates.update(name_index[name])
        for digest in v["pixels"]:candidates.update(pixel_index[digest])
        peers=[]
        for peer in sorted(candidates):
            names=sorted(v["names"]&owners[peer]["names"]);pixels=sorted(v["pixels"]&owners[peer]["pixels"])
            peers.append({"item_id":peer,"exact_brti_names":names,"identical_rgba_sha256":pixels})
        peers.sort(key=lambda p:(-len(p["identical_rgba_sha256"]),-len(p["exact_brti_names"]),p["item_id"]))
        counts["texture_only_candidates"]+=1
        if peers:counts["gaps_with_shared_name_or_pixels"]+=1
        if any(p["identical_rgba_sha256"] for p in peers):counts["gaps_with_identical_pixels"]+=1
        if len(peers)==1:counts["gaps_with_single_peer"]+=1
        gaps.append({"item":n["item"],"archive":n["archive"],"bfres_leaves":n["leaves"],"brti_names":sorted(v["names"]),"peer_candidates":peers,"selected_geometry":None,"native_geometry_binding_verified":False})
    require(len(gaps)==37 and len(records)==128,"partition")
    result={"schema":"acnh-npc-outfit-shared-model-evidence-v2","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"summary":dict(counts),"model_records":records,"missing_geometry_records":gaps,"native_material_binding_verified":False,"runtime_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k not in ("model_records","missing_geometry_records")},ensure_ascii=True))
    print("OUTFIT_TEXTURE_URI_EXAMPLES",json.dumps([{"item":r["item_id"],"images":[{"uri":i["uri"],"resolution":i["resolution"]} for i in r["images"]],"decoder_names":[p["decoder_output_name"] for p in owners[r["item_id"]]["pngs"]],"brti_names":sorted(owners[r["item_id"]]["names"])} for r in records[:5]],ensure_ascii=True))
if __name__=="__main__":main()
