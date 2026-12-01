#!/usr/bin/env python3
"""Classify 43 remake-name candidates and 165 NPC outfits without promoting associations."""
import argparse,json,tempfile,re
from pathlib import Path
from contextlib import closing
from collections import Counter,defaultdict
from catalog_api import Catalog,prepare_database,sha
from audit_catalog_thumbnail_gaps import rows,ITEMS
from build_static_preview_evidence import BASELINE,require

def main():
    p=argparse.ArgumentParser();p.add_argument("--gaps",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    report=json.loads(a.gaps.read_text("utf-8"))
    require(report["source_sha256"]==BASELINE and report["missing"]==430,"gap identity")
    targets=[r for r in report["records"] if r["candidates"]]
    outfits=[r for r in report["records"] if r["item"]["base_kind"]=="NpcOutfit"]
    require(len(targets)==43 and len(outfits)==165,"target scope")
    with tempfile.TemporaryDirectory() as tmp:
        source=prepare_database(Path(tmp));require(sha(source)==BASELINE,"database identity")
        with closing(Catalog(source).connect()) as db:
            table_names={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            meta=rows(db,"SELECT m.item_id,m.internal_name,m.base_kind,n.ResName,n.ClothGroup,n.ItemMenu,n.ItemShareTextureUniqueID,n.RemakeID FROM item_metadata m JOIN native_item_fields n USING(item_id)")
            by_id={r["item_id"]:r for r in meta}
            thumbs={r["item_id"]:r for r in rows(db,ITEMS)}
            parent_by_id={r["item_id"]:r for r in rows(db,"SELECT * FROM variant_variant_parent")}
            variants=defaultdict(list)
            for r in rows(db,"SELECT * FROM variant_variant_candidate"):variants[r["item_id"]].append(r)
            variant_links=defaultdict(list)
            for r in rows(db,"SELECT * FROM fresh_variant_image_link"):variant_links[r["source_path"]].append(r)
            variant_owner={r["variant_key"]:r["item_id"] for v in variants.values() for r in v}
            history=defaultdict(list)
            for r in rows(db,"SELECT source_path,png_path,png_git_blob,png_sha256 FROM historical_image_evidence"):history[r["source_path"]].append(r)
            nameowners=defaultdict(set)
            for r in meta:
                for n in (r["internal_name"],r["ResName"]):
                    if isinstance(n,str) and n:nameowners[n].add(r["item_id"])
            stats=Counter();kinds=Counter();out=[]
            for t in targets:
                item=t["item"]["item_id"];r=by_id[item];kinds[str(r["base_kind"])]+=1
                records=[]
                for v in t["candidates"]:
                    im=v["image"];path=im["source_path"];require(im["family"]=="FtrIcon","unexpected family")
                    m=re.fullmatch(r"(.+)_Remake_([0-9]+)_([0-9]+)",im["native_name"])
                    owners=set(nameowners.get(im["native_name"],set()))
                    if m:owners.update(nameowners.get(m.group(1),set()))
                    links=variant_links.get(path,[])
                    linkowners={variant_owner.get(l["variant_key"]) for l in links}
                    records.append({"image":im,"matches":v["matches"],"remake_body":int(m.group(2)) if m else None,"remake_fabric":int(m.group(3)) if m else None,
                        "name_owner_ids":sorted(owners),"variant_link_owner_ids":sorted(x for x in linkowners if x is not None),
                        "historical_exact_png": [h for h in history.get(path,[]) if h["png_sha256"]==im["png_sha256"]],
                        "exact_target_variant_link":item in linkowners})
                default=[v for v in records if v["remake_body"]==0 and v["remake_fabric"]==0]
                if any(v["exact_target_variant_link"] for v in records):category="existing_exact_target_variant_link"
                elif len(default)==1:category="single_remake_0_0_candidate"
                elif len(default)>1:category="multiple_remake_0_0_candidates"
                elif len(records)==1:category="single_nondefault_or_unsuffixed_candidate"
                else:category="multiple_nondefault_candidates"
                stats[category]+=1
                if any(v["historical_exact_png"] for v in records):stats["with_historical_digest"]+=1
                if any(set(v["variant_link_owner_ids"])-{item} for v in records):stats["has_other_variant_owner"]+=1
                out.append({"item":r,"parent":parent_by_id.get(item),"variant_count":len(variants[item]),"classification":category,"candidates":records,"selected_source":None,"native_binding_verified":False})
            # Do not treat ClothGroup or ItemMenu as an identity key. Test actual exact
            # native model/name and non-sentinel texture-sharing fields separately.
            valid=lambda v: v is not None and str(v).strip() not in ("","0","-1","65535","4294967295","None")
            fields=("ResName","ItemShareTextureUniqueID","ClothGroup","ItemMenu","RemakeID")
            indexes={f:defaultdict(list) for f in fields}
            for r in meta:
                for f in fields:
                    if valid(r[f]):indexes[f][str(r[f])].append(r["item_id"])
            outfitrows=[];counts=Counter();prefixes=Counter()
            for t in outfits:
                item=t["item"]["item_id"];r=by_id[item]
                signals={}
                for f in fields:
                    ids=[i for i in indexes[f].get(str(r[f]),[]) if i!=item] if valid(r[f]) else []
                    hits=[i for i in ids if i in thumbs]
                    if ids:counts[f+"_peer"]+=1
                    if hits:counts[f+"_mapped_peer"]+=1
                    signals[f]={"value":r[f],"peer_count":len(ids),"mapped_peer_count":len(hits),"mapped_examples":[{"item":by_id[i],"thumbnail":thumbs[i]} for i in hits[:12]]}
                name=str(r["ResName"] or r["internal_name"] or "")
                prefix=re.match(r"^[A-Za-z_]+",name)
                prefixes[prefix.group() if prefix else "(none)"]+=1
                outfitrows.append({"item":r,"parent":parent_by_id.get(item),"variant_count":len(variants[item]),"peer_signals":signals,"selected_source":None,"native_binding_verified":False})
            require(len(out)==43 and len(outfitrows)==165,"target coverage")
        require(sha(source)==BASELINE,"immutable source")
    result={"schema":"acnh-final-ftr-npc-outfit-evidence-v1","source_sha256":BASELINE,"ftr_items":43,"ftr_kind_counts":dict(kinds),"ftr_signals":dict(stats),"npc_outfits":165,"outfit_peer_counts":dict(counts),"outfit_name_prefixes":dict(prefixes),"resolved":0,"native_binding_verified":False,"ftr_records":out,"outfit_records":outfitrows}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k not in ("ftr_records","outfit_records","outfit_name_prefixes")},ensure_ascii=True))
if __name__=="__main__":main()
