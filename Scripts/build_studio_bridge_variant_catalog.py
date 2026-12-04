#!/usr/bin/env python3
"""Create a derived bridge variant index from accepted static previews.
Names and source item IDs are not proof of native runtime selection.
"""
import argparse, hashlib, json, re
from pathlib import Path

BRIDGES={5912:"BridgeStone",5913:"BridgeSuspension",5914:"BridgeWood",5915:"BridgeBricks",5916:"BridgeJapanese",5917:"BridgeLog",5918:"BridgeRed",5919:"BridgeIron"}
SUFFIXES=("03","04","05","Diagonal025","Diagonal030","Diagonal035")
def require(ok,msg):
    if not ok: raise ValueError(msg)
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--input",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();root=a.input.resolve();out=a.output.resolve()
    require(not out.is_relative_to(root),"separate output")
    source=root/"manifest.json";m=json.loads(source.read_text())
    require(m["schema"]=="acnh-studio-structure-albedo-preview-v1","source schema")
    require(m["summary"]["preview_models"]==55 and m["summary"]["blocked_models"]==1,"source accounting")
    indexed={}
    for r in m["records"]:
        k=(r["item_id"],r["name"])
        require(k not in indexed,"duplicate source record")
        indexed[k]=r
    require(len(indexed)==56,"source record count")
    groups=[];seen=set()
    for item,stem in sorted(BRIDGES.items()):
        expected={(item,stem+s) for s in SUFFIXES}
        require({k for k in indexed if k[0]==item}==expected,"exact bridge variant partition")
        variants=[]
        for suffix in SUFFIXES:
            k=(item,stem+suffix);r=indexed[k]
            require(r["status"]=="preview" and r["preview_policy"]=="derived_snow_filtered" and not r["complete_native_material"],"source preview policy")
            path=(root/r["path"]).resolve()
            require(path.is_relative_to(root) and sha(path)==r["sha256"],"source GLB identity")
            require(path.read_bytes()[:4]==b"glTF","GLB magic")
            seen.add(k)
            variants.append({"variant_id":suffix,"name":k[1],"source_path":r["path"],"glb_sha256":r["sha256"],"orientation_label":"diagonal" if suffix.startswith("Diagonal") else "straight","native_runtime_selection_verified":False})
        groups.append({"item_id":item,"family":stem,"default_preview_variant":"03","default_is_derived_ui_choice":True,"variants":variants})
    require(len(groups)==8 and len(seen)==48,"bridge coverage")
    remaining=[{"item_id":k[0],"name":k[1],"status":r["status"]} for k,r in indexed.items() if k not in seen]
    require(len(remaining)==8 and sum(x["status"]=="preview" for x in remaining)==7,"nonbridge partition")
    result={"schema":"acnh-studio-bridge-variant-catalog-v1","source_manifest_sha256":sha(source),"summary":{"bridge_families":8,"bridge_variants":48,"nonbridge_records":8},"groups":groups,"nonbridge_records":remaining,"runtime_selection_verified":False,"client_integrated":False}
    out.mkdir(parents=True,exist_ok=True)
    (out/"bridge-variants.json").write_text(json.dumps(result,indent=2)+"\n","utf-8")
    print("STUDIO_BRIDGE_VARIANT_CATALOG",json.dumps(result["summary"]),flush=True)
if __name__=="__main__":main()
