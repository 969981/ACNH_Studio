#!/usr/bin/env python3
"""Inventory exact original NPC outfit archive candidates and native field values."""
import argparse, json, tempfile, subprocess, re
from collections import Counter,defaultdict
from contextlib import closing
from pathlib import Path
from catalog_api import Catalog,prepare_database,sha
from audit_catalog_thumbnail_gaps import rows
from build_static_preview_evidence import BASELINE,require
UPSTREAM="8070bdffdaf57066e76b022e2f0b18d8220510f5"

def main():
    p=argparse.ArgumentParser();p.add_argument("--upstream",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args]).decode("utf-8")
    require(git("rev-parse","HEAD").strip()==UPSTREAM,"upstream identity")
    tree=git("ls-tree","-r","HEAD").splitlines()
    index=defaultdict(list);families=Counter()
    for line in tree:
        header,path=line.split("\t",1)
        mode,kind,blob=header.split()
        if kind!="blob" or not re.search(r"/Model/",path):continue
        name=Path(path).name
        # Original compressed model container only, not derived PNG or guessed names.
        suffix=".Nin_NX_NVN.zs"
        if not name.endswith(suffix):continue
        stem=name[:-len(suffix)]
        row={"path":path,"git_blob":blob,"stem":stem}
        index[stem].append(row)
        # Explicit known archive prefixes; candidate matching only.
        if stem.startswith("Layout_"):continue
        if "_" in stem:
            prefix,rest=stem.split("_",1)
            if prefix in ("Npc","NpcOutfit","NpcCloth","Cloth","Outfit","Model","Nnpc"):
                index[rest].append(row);families[prefix]+=1
    with tempfile.TemporaryDirectory() as td:
        source=prepare_database(Path(td));require(sha(source)==BASELINE,"database identity")
        with closing(Catalog(source).connect()) as db:
            cols={r[1] for r in db.execute("PRAGMA table_info(native_item_fields)")}
            fields=[f for f in ("ResName","NpcOutfit","NpcGender","ClothGroup","ItemMenu","ItemShareTextureUniqueID","RemakeID") if f in cols]
            selection=",".join("n."+f for f in fields)
            data=rows(db,"SELECT m.item_id,m.internal_name,m.base_kind,"+selection+" FROM item_metadata m JOIN native_item_fields n USING(item_id) WHERE m.base_kind='NpcOutfit' ORDER BY m.item_id")
            require(len(data)==165,"NPC outfit scope")
            field_values={f:Counter(str(r.get(f)) for r in data) for f in fields}
            records=[];counts=Counter()
            for r in data:
                names={v for v in (r.get("internal_name"),r.get("ResName")) if isinstance(v,str) and v}
                candidates={v["path"]:v for name in names for v in index.get(name,[]) if not v["stem"].startswith("Layout_")}
                for name in names:
                    for prefix in ("Npc_","NpcOutfit_","NpcCloth_","Cloth_","Outfit_","Model_","Nnpc_"):
                        for v in index.get(prefix+name,[]):candidates[v["path"]]=v
                if candidates:counts["has_archive_candidate"]+=1
                else:counts["no_exact_archive_candidate"]+=1
                if len(candidates)==1:counts["single_archive_candidate"]+=1
                if len(candidates)>1:counts["multiple_archive_candidates"]+=1
                records.append({"item":r,"archive_candidates":sorted(candidates.values(),key=lambda v:v["path"]),"selected_source":None,"native_binding_verified":False})
        require(sha(source)==BASELINE,"immutable source")
    result={"schema":"acnh-npc-outfit-original-model-inventory-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,
        "outfits":165,"available_fields":fields,"field_value_counts":{f:dict(c) for f,c in field_values.items()},
        "archive_prefix_inventory":dict(families),"summary":dict(counts),"resolved":0,"native_binding_verified":False,"records":records}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k not in ("records","field_value_counts")},ensure_ascii=True))
if __name__=="__main__":main()
