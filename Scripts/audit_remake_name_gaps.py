#!/usr/bin/env python3
"""Read accepted artifacts without reinterpreting candidate names as verified."""
import argparse,hashlib,json,sqlite3
from pathlib import Path
def main():
    p=argparse.ArgumentParser();p.add_argument("--names",type=Path,required=True);p.add_argument("--dispatch",type=Path,required=True);p.add_argument("--out",type=Path,required=True);a=p.parse_args()
    m=json.loads((a.names/"manifest.json").read_text());dbpath=a.names/"native-remake-names.sqlite3"
    assert hashlib.sha256(dbpath.read_bytes()).hexdigest()==m["sqlite_sha256"]=="97b4a86cae86305ce44e914998a0228f4785cb43ed6d4d8f2b2b18e689011768"
    d=json.loads((a.dispatch/"message-dispatch.json").read_text());assert d["source_commit"]==m["upstream_commit"] and d["elf_sha256"]==m["elf_sha256"] and d["nso_sha256"]==m["nso_sha256"]
    assert d["message_archives"]==m["archive_sha256"] and not d["runtime_verified"]
    with sqlite3.connect(dbpath.resolve().as_uri()+"?mode=ro",uri=True) as db:
        db.row_factory=sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        assert db.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
        groups=[dict(r) for r in db.execute("SELECT k.native_index,k.english,count(*) AS missing_slots,count(DISTINCT s.item_id) AS items FROM remake_slot s JOIN item_kind i USING(item_id) JOIN native_kind k USING(native_index) WHERE s.status='missing_expected_body_label' GROUP BY k.native_index,k.english ORDER BY missing_slots DESC,k.native_index")]
        missing=[dict(r) for r in db.execute("SELECT s.item_id,s.index_value,k.native_index,k.english,s.expected_label,(SELECT count(*) FROM body_name b WHERE b.item_id=6426 AND b.selector='body' AND b.index_value=s.index_value) AS representative_locale_count FROM remake_slot s JOIN item_kind i USING(item_id) JOIN native_kind k USING(native_index) WHERE s.status='missing_expected_body_label' ORDER BY s.item_id,s.index_value")]
        photo=[r for r in missing if r["native_index"]==116 and r["representative_locale_count"]==14]
        photo_direct=[dict(r) for r in db.execute("SELECT s.item_id,s.index_value,s.expected_label FROM remake_slot s JOIN item_kind i USING(item_id) WHERE i.native_index=116 AND s.status='exact_ordinary_body_label' ORDER BY s.item_id,s.index_value")]
        fabric=[dict(r) for r in db.execute("SELECT s.item_id,s.index_value,count(f.locale) AS candidate_locales FROM remake_slot s LEFT JOIN fabric_name_candidate f ON f.item_id=s.item_id AND f.selector=s.selector AND f.index_value=s.index_value WHERE s.selector='fabric' GROUP BY s.item_id,s.index_value ORDER BY s.item_id,s.index_value")]
        assert len(missing)==3828 and len(fabric)==1578
        assert sum(r["missing_slots"] for r in groups)==3828
        assert all(r["candidate_locales"]==14 for r in fabric)
        # Compare native member records to the actual name database, not just counts.
        representative={(r["locale"],r["member"],r["label"],r["text_index"],r["text"],r["msbt_sha256"]) for r in d["photo_representative"]["exact_original_key_records"] if r["malformed_controls"]==0}
        archived={tuple(r) for r in db.execute("SELECT locale,member,label,text_index,text,msbt_sha256 FROM body_name WHERE item_id=6426")}
        assert len(representative)==112 and representative==archived
    refs={k:v["lexical_refs"] for k,v in d["literal_references"].items()}
    report={"schema":"acnh-remake-name-gap-audit-v1","source_db_sha256":m["sqlite_sha256"],"source_dispatch_sha256":hashlib.sha256((a.dispatch/"message-dispatch.json").read_bytes()).hexdigest(),"missing_body_groups":groups,"missing_body_slots":len(missing),"photo_candidate_slots":len(photo),"photo_candidate_items":len({r["item_id"] for r in photo}),"photo_direct_slots":len(photo_direct),"photo_direct_rows":photo_direct,"non_photo_or_uncovered_slots":len(missing)-len(photo),"fabric_candidate_slots":len(fabric),"representative_cross_source_records":len(representative),"literal_references":refs,"direct_branch_candidates":d["direct_branch_candidates"],"missing":missing,"runtime_verified":False,"photo_member_ownership_verified":False,"fabric_formatter_verified":False}
    a.out.mkdir(parents=True,exist_ok=False)
    (a.out/"name-gap-audit.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k not in ("missing","photo_direct_rows")},ensure_ascii=False))
if __name__=="__main__":main()
