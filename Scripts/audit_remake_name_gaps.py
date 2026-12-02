#!/usr/bin/env python3
"""Read accepted artifacts without reinterpreting candidate names as verified."""
import argparse,hashlib,json,sqlite3
from pathlib import Path
def main():
    p=argparse.ArgumentParser();p.add_argument("--names",type=Path,required=True);p.add_argument("--dispatch",type=Path,required=True);p.add_argument("--out",type=Path,required=True);p.add_argument("--native",type=Path);a=p.parse_args()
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
        # Expand the candidate mapping against the archived original records.
        # No promotion until the native receiver and ID/kind semantics close.
        assert len(photo)==3824
        by_index={}
        for r in db.execute("SELECT locale,member,label,text_index,text,msbt_sha256 FROM body_name WHERE item_id=6426 AND selector='body' ORDER BY index_value,locale"):
            parts=r["label"].rsplit("_",2)
            assert len(parts)==3 and parts[0]=="Bromide" and parts[1]=="06426",dict(r)
            idx=int(parts[2]);assert 0<=idx<8
            assert r["member"].endswith("STR_Remake_BodyColor.msbt"),dict(r)
            entries=by_index.setdefault(idx,{})
            assert r["locale"] not in entries
            entries[r["locale"]]=dict(r)
        assert set(by_index)==set(range(8)) and all(len(v)==14 for v in by_index.values())
        locales=set(by_index[0]);assert all(set(v)==locales for v in by_index.values())
        expanded=[]
        for r in photo:
            assert r["english"]=="Bromide" and r["expected_label"]==f'Bromide_{r["item_id"]:05d}_{r["index_value"]}',r
            for loc in sorted(locales):
                original=by_index[r["index_value"]][loc]
                assert original["label"]==f'Bromide_06426_{r["index_value"]}'
                expanded.append({"item_id":r["item_id"],"index_value":r["index_value"],
                    "requested_label":r["expected_label"],"representative_item_id":6426,
                    "source":original,"evidence_status":"candidate_native_semantics_pending"})
        native_join=None
        if a.native is not None:
            native_path=a.native/"native-getters.json"
            native=json.loads(native_path.read_text())
            assert native["schema"]=="acnh-remake-getter-proof-candidates-v15"
            assert native["elf_sha256"]==m["elf_sha256"] and native["nso_sha256"]==m["nso_sha256"]
            kind=native["photo_kind_resource_proof"]
            emu=native["native_emulator_proof"]
            assert kind["photo_item_count"]==479 and kind["representative_item_id"]==6426
            assert kind["item_count"]==11178 and kind["kind_count"]==189
            assert kind["kind_hash_matches"]==[{"physical_row":116,"name":"Bromide"}]
            assert emu["photo_zero_flag_cases_passed"]==479*64
            assert emu["other_id_cases_passed"]==644 and emu["getter_cases_passed"]==5
            assert emu["original_instruction_bytes"] and emu["receiver_memory_read_only"]
            ids=set(kind["photo_item_ids"])
            assert len(ids)==479 and 6426 in ids
            expected_candidates={(ident,idx) for ident in ids-{6426} for idx in range(8)}
            expected_direct={(6426,idx) for idx in range(8)}
            actual_candidates={(r["item_id"],r["index_value"]) for r in photo}
            actual_direct={(r["item_id"],r["index_value"]) for r in photo_direct}
            assert actual_candidates==expected_candidates and actual_direct==expected_direct
            actual_expanded={(r["item_id"],r["index_value"],r["source"]["locale"]) for r in expanded}
            assert actual_expanded=={(ident,idx,loc) for ident,idx in expected_candidates for loc in locales}
            assert len(actual_expanded)==53536
            native_join={"native_artifact_sha256":hashlib.sha256(native_path.read_bytes()).hexdigest(),
                "source_item_kind_sha256":kind["item_kind_sha256"],"source_item_param_sha256":kind["item_param_sha256"],
                "original_photo_ids":len(ids),"candidate_photo_ids":len(ids)-1,"candidate_slot_set_matches":len(actual_candidates),
                "direct_slot_set_matches":len(actual_direct),"candidate_locale_set_matches":len(actual_expanded),
                "native_instruction_cases":emu["photo_zero_flag_cases_passed"]+emu["other_id_cases_passed"]+emu["getter_cases_passed"],
                "exact_cross_artifact_sets_verified":True,"production_initializer_verified":False,
                "native_member_ownership_verified":False,"promotion_authorized":False}
        assert len(expanded)==3824*14
        assert len({(r["item_id"],r["index_value"],r["source"]["locale"]) for r in expanded})==len(expanded)

    refs={k:v["lexical_refs"] for k,v in d["literal_references"].items()}
    report={"schema":"acnh-remake-name-gap-audit-v1","source_db_sha256":m["sqlite_sha256"],"source_dispatch_sha256":hashlib.sha256((a.dispatch/"message-dispatch.json").read_bytes()).hexdigest(),"missing_body_groups":groups,"missing_body_slots":len(missing),"photo_candidate_slots":len(photo),"photo_candidate_items":len({r["item_id"] for r in photo}),"photo_direct_slots":len(photo_direct),"photo_direct_rows":photo_direct,"non_photo_or_uncovered_slots":len(missing)-len(photo),"fabric_candidate_slots":len(fabric),"representative_cross_source_records":len(representative),"literal_references":refs,"direct_branch_candidates":d["direct_branch_candidates"],"missing":missing,"runtime_verified":False,"photo_member_ownership_verified":False,"fabric_formatter_verified":False}
    a.out.mkdir(parents=True,exist_ok=False)
    candidate_path=a.out/"photo-name-candidate.ndjson"
    with candidate_path.open("w",encoding="utf8",newline="\n") as stream:
        for row in expanded:stream.write(json.dumps(row,ensure_ascii=False,sort_keys=True)+"\n")
    report["photo_candidate_expansion"]={"rows":len(expanded),"slots":len(photo),"locales":len(locales),
        "sha256":hashlib.sha256(candidate_path.read_bytes()).hexdigest(),
        "representative_key_verified":True,"promotion_authorized":False}
    report["native_cross_artifact_join"]=native_join
    (a.out/"name-gap-audit.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k not in ("missing","photo_direct_rows")},ensure_ascii=False))
if __name__=="__main__":main()
