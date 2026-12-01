#!/usr/bin/env python3
"""Audit original item-specific remake label identities without guessing the native kind map."""
import argparse,hashlib,json,re,sqlite3,urllib.request
from collections import Counter,defaultdict
from pathlib import Path
from acnh_formats import parse_sarc,parse_msbt,decompress,parse_bcsv
from acnh303_r77_build_native_catalog import visible_msbt
PIN="08e203a20befe5536ffc723b33e38b342b5f5b58"
BASE=f"https://raw.githubusercontent.com/969981/ACNH_Resources/{PIN}/e10617820db06889e1638499478da0de_NCA/1/"
LOCALES="CNzh TWzh JPja KRko USen EUen USes EUes USfr EUfr EUde EUit EUnl EUru".split()
MEMBERS={"Remake/STR_Remake_BodyColor.msbt":"body","Remake/STR_Remake_FabricColor.msbt":"fabric"}
def get(rel):
    with urllib.request.urlopen(BASE+rel,timeout=60) as f:b=f.read(64*1024*1024+1)
    if len(b)>64*1024*1024:raise ValueError("source too large")
    return b
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--db",required=True,type=Path);p.add_argument("--manifest",required=True,type=Path);p.add_argument("--out",required=True,type=Path);a=p.parse_args()
    m=json.loads(a.manifest.read_text());assert m["item_instance_scope_gate"] is True
    with a.db.open("rb") as f:assert hashlib.file_digest(f,"sha256").hexdigest()==m["sqlite_sha256"]
    with sqlite3.connect(a.db.resolve().as_uri()+"?mode=ro",uri=True) as db:
        profiles=db.execute("SELECT p.item_id,p.remake_count_a,p.remake_count_b,m.original_kind FROM item_instance_profile p JOIN item_metadata m USING(item_id) ORDER BY p.item_id").fetchall()
    assert len(profiles)==11178
    kindraw=get("Bcsv/ItemKind.bcsv");_,kinds=parse_bcsv(kindraw)
    assert len(kinds)==189
    kindlabels={r["hash_87BF00E8"] for r in kinds}
    source={"Bcsv/ItemKind.bcsv":sha(kindraw)}
    bylocale={};alltexts=[]
    for loc in LOCALES:
        rel=f"Message/String_{loc}.sarc.zs";raw=get(rel);source[rel]=sha(raw)
        plain,_=decompress(raw,limit=64*1024*1024);_,entries=parse_sarc(plain)
        texts={};found=set()
        for member,b in entries:
            if member not in MEMBERS:continue
            if member in found:raise ValueError("duplicate MSBT member")
            found.add(member)
            for entry in parse_msbt(b)["entries"]:
                label=entry["label"]
                if (member,label) in texts:raise ValueError("duplicate original label")
                visible,_,errors=visible_msbt(entry["text"])
                r={"locale":loc,"member":member,"label":label,"text_index":entry["index"],"text":visible,"malformed_controls":errors,"msbt_sha256":sha(b)}
                texts[member,label]=r
                alltexts.append(r)
        assert found==set(MEMBERS),loc
        bylocale[loc]=texts
    # The original body-name formatter uses %s_%05d_%d.
    # Prefix comes from a native lookup table, not simply the inventory kind.
    # Preserve all matching suffix candidates and tag exact kind-label matches.
    candidates=defaultdict(list)
    for member,label in bylocale["CNzh"]:
        match=re.fullmatch(r"(.+)_(\d{5})_(\d+)",label or "")
        if match:
            prefix,ident,index=match.groups()
            candidates[MEMBERS[member],int(ident),int(index)].append((member,label,prefix))
    stats=Counter();slots=[];localized=[]
    for ident,body,fabric,kind in profiles:
        if ident==65534:continue
        k=kind.removeprefix("Kind_") if isinstance(kind,str) else ""
        for selector,n in (("body",body),("fabric",fabric)):
            if not isinstance(n,int) or not 1<=n<=8:continue
            for index in range(n):
                hits=candidates[selector,ident,index]
                exact=[h for h in hits if h[2]==k and k in kindlabels]
                status="unique_kind_prefix_candidate" if len(exact)==1 else "ambiguous_or_unresolved" if hits else "missing_direct_label"
                stats[f"{selector}:{status}"]+=1
                slots.append({"item_id":ident,"selector":selector,"index":index,"original_kind":kind,"status":status,"labels":[{"member":h[0],"label":h[1],"prefix":h[2]} for h in hits],"native_prefix_map_verified":False})
                for member,label,prefix in hits:
                    for loc in LOCALES:
                        r=bylocale[loc].get((member,label))
                        if r:localized.append({"item_id":ident,"selector":selector,"index":index,"prefix":prefix,**r})
    report={"source_commit":PIN,"source_sha256":source,"itemkind_rows":len(kinds),"native_body_formatter":"01B003D0 / 01B000C0: %s_%05d_%d","native_prefix_map_verified":False,"runtime_verified":False,"original_text_count":len(alltexts),"slot_count":len(slots),"localized_candidate_count":len(localized),"statistics":dict(stats),"slots":slots,"localized_candidates":localized}
    a.out.mkdir(parents=True,exist_ok=False)
    (a.out/"item-remake-name-audit.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({k:v for k,v in report.items() if k not in ("slots","localized_candidates","source_sha256")},ensure_ascii=False))
if __name__=="__main__":main()
