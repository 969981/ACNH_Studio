#!/usr/bin/env python3
"""Locate final non-photo name gap and compare original keys, without inferred fallback."""
import argparse,hashlib,json,re,sqlite3
from pathlib import Path
from collections import defaultdict
from audit_item_remake_names import get,parse_sarc,parse_msbt,decompress,visible_msbt,LOCALES,parse_bcsv
def main():
    p=argparse.ArgumentParser();p.add_argument("--names",type=Path,required=True);p.add_argument("--out",type=Path,required=True);a=p.parse_args()
    m=json.loads((a.names/"manifest.json").read_text());dbpath=a.names/"native-remake-names.sqlite3"
    sha=lambda b:hashlib.sha256(b).hexdigest()
    assert sha(dbpath.read_bytes())==m["sqlite_sha256"]=="97b4a86cae86305ce44e914998a0228f4785cb43ed6d4d8f2b2b18e689011768"
    with sqlite3.connect(dbpath.resolve().as_uri()+"?mode=ro",uri=True) as db:
        db.row_factory=sqlite3.Row
        gaps=[dict(r) for r in db.execute("SELECT s.item_id,s.index_value,s.expected_label,k.english FROM remake_slot s JOIN item_kind i USING(item_id) JOIN native_kind k USING(native_index) WHERE s.status='missing_expected_body_label' AND k.native_index<>116 ORDER BY s.item_id,s.index_value")]
    assert len(gaps)==4 and len({r["item_id"] for r in gaps})==1 and all(r["english"]=="EventObjFtr" for r in gaps)
    item=gaps[0]["item_id"]
    b=get("Bcsv/ItemParam.bcsv");assert sha(b)==m["itemparam_sha256"];_,items=parse_bcsv(b)
    b=get("Bcsv/ItemRemake.bcsv");remake_sha=sha(b);_,remakes=parse_bcsv(b)
    ir=next(r for r in items if int(r["hash_54706054"])==item)
    remake_id=int(ir["hash_CB5EB33F"])
    rr=[r for r in remakes if int(r["hash_54706054"])==remake_id]
    assert len(rr)==1
    reverse=int(rr[0]["hash_FD9AF1E1"])
    parents=[int(r["hash_54706054"]) for r in items if int(r["hash_CB5EB33F"])==remake_id]
    candidates=set(parents)|{item,reverse}
    matches=[];shared=[];kind_keys=defaultdict(set)
    for loc in LOCALES:
        rel=f"Message/String_{loc}.sarc.zs";b=get(rel);assert sha(b)==m["archive_sha256"][rel]
        plain,_=decompress(b,limit=64*1024*1024);_,entries=parse_sarc(plain)
        for member,msbt in entries:
            if not member.startswith("Remake/"):continue
            digest=sha(msbt)
            for e in parse_msbt(msbt)["entries"]:
                key=e["label"] or "";match=re.fullmatch(r"(.+)_(\d{5})_(\d+)",key)
                is_match=match and int(match[2]) in candidates
                if match and match[1]=="EventObjFtr":kind_keys[loc].add(key)
                if not is_match and "Common" not in member:continue
                txt,_,errors=visible_msbt(e["text"])
                record={"locale":loc,"member":member,"label":key,"text":txt,"text_index":e["index"],"malformed_controls":errors,"sha256":digest}
                if is_match:matches.append(record)
                elif loc=="CNzh":shared.append(record)
    report={"schema":"acnh-remake-special-gap-v1","item_id":item,"missing_slots":gaps,"itemparam_row":ir,"itemremake_sha256":remake_sha,"itemremake_row":rr[0],"remake_id":remake_id,"reverse_item_id":reverse,"parent_item_ids":parents,"candidate_records":matches,"all_event_obj_ftr_keys":{k:sorted(v) for k,v in kind_keys.items()},"shared_cnzh_inventory":shared,"runtime_verified":False,"fallback_verified":False}
    a.out.mkdir(parents=True,exist_ok=False)
    (a.out/"special-gap.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
    print(json.dumps({"item_id":item,"remake_id":remake_id,"reverse_item_id":reverse,"parents":parents,"gaps":gaps,"candidate_records":len(matches),"cnzh_candidates":[r for r in matches if r["locale"]=="CNzh"],"event_obj_ftr_keys":sorted(kind_keys["CNzh"])},ensure_ascii=False))
if __name__=="__main__":main()
