#!/usr/bin/env python3
"""ADB ItemCapabilityCore V1.4: ROM static rules and separate delivery policy.

Never equates CanPut with pickup. Kind association uses original label CRC32.
Inputs are checked against raw BCSV; outputs are new files, not ROM edits.
"""
import argparse
import collections
import csv
import hashlib
import json
import sqlite3
import tempfile
import zlib
from pathlib import Path
import acnh303_item_record_codec as codec

NCA = "e10617820db06889e1638499478da0de_NCA/1/Bcsv"
DEC = "UnPack/1/Bcsv"
ID, LABEL, KIND, NAME, STACK = ("hash_54706054", "hash_87BF00E8",
    "hash_FC275E86", "hash_3FEBC642", "hash_4C9BA961")
FLAGS = ("CanBury", "CanEat", "CanFtr", "CanGift", "CanNpcBirthdayPresent",
    "CanNpcPresent", "CanPlant", "CanPut", "CanPutWallAndFloor", "CanSell",
    "CanSellSimple", "CanSetChest", "CanSetCloset", "CanSetInTrashBox",
    "CanSetItem", "CanUsePhotoStudio", "CantTakeOver", "IsCollectAchievement")
LABEL_JP = "hash_036E8EBE"
KIND_HASH = "hash_5270EB75"
SECONDARY = "hash_0CE69142"  # raw u16, meaning unresolved
PRICE = "hash_718B024D"  # CRC32("Price s32")
def label_crc(label):
    return zlib.crc32(label.encode("utf-8")) & 0xffffffff

def kind_crc_index(kinds):
    result = {label_crc(label): label for label in kinds}
    assert len(result) == len(kinds), "ItemKind label CRC32 collision"
    return result
RUNTIME = ("can_inventory", "can_native_drop", "can_native_place",
           "can_spawn_dropped", "can_visitor_pickup", "can_take_home",
           "can_wrap", "can_discard", "can_storage", "max_stack", "free_param_type")

def sha(b):
    return hashlib.sha256(b).hexdigest()

def flag_hash(n):
    return f"hash_{zlib.crc32((n+' u8').encode()) & 0xffffffff:08X}"

def load_table(root, name, count, size, check_fields):
    cp, mp, rp = (root/DEC/(name+".csv"), root/DEC/(name+".json"),
                  root/NCA/(name+".bcsv"))
    meta = json.loads(mp.read_text("utf-8"))
    raw = rp.read_bytes()
    assert meta["row_count"] == count and meta["row_size"] == size
    fields = {c["name"]: c for c in meta["columns"]}
    with cp.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == count
    seen = set()
    previous = None
    for idx, r in enumerate(rows):
        off = int(r["_row_offset_raw"])
        assert int(r["_row_index"]) == idx and 0 <= off <= len(raw)-size
        if previous is not None:
            assert off == previous + size
        previous = off
        for field, typ in check_fields.items():
            c = fields[field]
            pos, width = c["offset"], c["width_hint"]
            assert 0 <= pos < pos+width <= size
            b = raw[off+pos:off+pos+width]
            if typ == "text":
                val = b.split(b"\0", 1)[0].decode("utf-8")
                assert val == r[field], (name, idx, field, val, r[field])
            else:
                assert width == typ and int.from_bytes(b, "little") == int(r[field]), (name, idx, field)
        ident = int(r[ID])
        assert ident not in seen
        seen.add(ident)
        r["_row_sha256"] = sha(raw[off:off+size])
    sources = {str(p.relative_to(root)): sha(p.read_bytes()) for p in (cp,mp,rp)}
    return rows, sources

def join_kind(r, kinds, crc_index):
    raw = r[KIND].removeprefix("Kind_")
    label = crc_index.get(int(r[KIND_HASH]))
    if label is None:
        raise ValueError("unresolved native kind hash: " + r[ID])
    if raw in kinds:
        assert raw == label, (r[ID], raw, label)
        return label, "exact_label_and_crc32"
    return label, "native_label_crc32"

def s16(n):
    assert 0 <= n <= 65535
    return n-65536 if n >= 32768 else n

def rule_record(r):
    flags = {n: int(r[flag_hash(n)]) for n in FLAGS}
    assert all(v in (0,1) for v in flags.values())
    return {"label":r[LABEL], "kind_id":int(r[ID]),
            "source_row_index":int(r["_row_index"]), "source_row_offset":int(r["_row_offset_raw"]),
            "source_row_sha256":r["_row_sha256"], "stack_raw_u16":int(r[STACK]),
            "stack_s16":s16(int(r[STACK])), "flags":flags,
            "raw_fields":{k:v for k,v in r.items() if k.startswith("hash_")}}

def item_record(r, kinds, crc_index):
    parent, evidence = join_kind(r, kinds, crc_index)
    rule = kinds[parent]
    flags = rule["flags"]
    raw = rule["stack_s16"]
    candidate = None if flags is None else bool(flags["CanSetItem"])
    # CanPut is NOT a delivery filter. TakeOver is not automatically a travel ban.
    label = parent
    amount, unit = None, None
    quantity_model = "ordinary_stack_candidate" if raw > 0 else "single_record_candidate"
    if raw < 0:
        quantity_model = "special_unresolved"
        if parent == "Money" and r[NAME].endswith("Bell"):
            amount, unit = int(r[NAME].removesuffix("Bell")), "bell"
        elif parent == "Turnip" and r[NAME].startswith("Kabu_"):
            amount, unit = int(r[NAME].removeprefix("Kabu_")), "turnip"
        if amount is not None:
            assert amount == int(r[PRICE]), (r[ID], amount, r[PRICE])
            quantity_model = "denomination_item_id"
    reasons = []
    if candidate is None: reasons.append("kind_mapping_unproven")
    elif not candidate: reasons.append("static_CanSetItem_zero")
    if flags and flags["CantTakeOver"]: reasons.append("takeover_restriction_needs_context")
    if label.startswith("Dummy") or "Quest" in label or label in ("HousePost","ShopTorso"):
        reasons.append("special_object_review")
    if raw < 0:
        reasons.append("special_denomination_operation_review")
    if candidate and not reasons:
        policy = "candidate"
        reasons.append("static_inventory_candidate_not_runtime_verified")
    else:
        policy = "review"
    return {"item_id":int(r[ID]), "internal_name":r[NAME],
            "original_kind":r[KIND], "base_kind":parent,
            "base_kind_evidence":evidence, "kind_label_crc32":int(r[KIND_HASH]),
            "static_flags":flags, "quantity_model":quantity_model,
            "nominal_amount":amount, "nominal_unit":unit,
            "inventory_static_candidate":candidate,
            "max_stack_raw_s16":raw,
            "max_stack_candidate":raw if raw is not None and raw>0 else 1 if raw==0 else None,
            "stack_evidence":("positive_rom_rule" if raw>0 else "zero_single_item_candidate" if raw==0 else "special_sentinel") if raw is not None else "kind_mapping_unproven",
            "policy":policy, "policy_reasons":reasons,
            "source_row_index":int(r["_row_index"]), "source_row_offset":int(r["_row_offset_raw"]),
            "source_row_sha256":r["_row_sha256"], **dict.fromkeys(RUNTIME)}

def ordinary_merge_model(a,b,limit,compatible=True):
    """Static arithmetic model only; no record identity or runtime validation."""
    if not compatible or not 2<=limit<=255 or not 1<=a<=limit or not 1<=b<=limit:
        return None
    total=a+b
    # Native 01AF4104 compares low bytes; refuse overflow rather than infer.
    if total>255:return None
    return min(total,limit),max(0,total-limit)

def stack_model_selftest():
    for limit in (3,5,10,30,50,99):
        for a in range(1,limit+1):
            for b in range(1,limit+1):
                first,second=ordinary_merge_model(a,b,limit)
                assert first+second==a+b and 1<=first<=limit and 0<=second<=limit
                assert first==min(a+b,limit)
                assert first-1 in range(limit)
                if second:assert second-1 in range(limit)
        assert ordinary_merge_model(0,1,limit) is None
        assert ordinary_merge_model(1,limit+1,limit) is None
        assert ordinary_merge_model(1,1,limit,False) is None
    assert ordinary_merge_model(1,1,-1) is None
    assert ordinary_merge_model(1,1,0) is None
    assert ordinary_merge_model(255,1,255) is None

def selftest():
    codec.selftest()
    stack_model_selftest()
    flags = {x:0 for x in FLAGS}
    flags["CanSetItem"] = 1
    kinds = {"Fish":{"flags":flags,"stack_s16":0}, "Ftr":{"flags":flags,"stack_s16":0},
             "Flower":{"flags":flags,"stack_s16":10}, "Turnip":{"flags":flags,"stack_s16":-1}}
    idx=kind_crc_index(kinds)
    r = {ID:"42",NAME:"test",KIND:"Kind_Fish",KIND_HASH:str(label_crc("Fish")),
         PRICE:"0","_row_index":"0","_row_offset_raw":"0","_row_sha256":"x"}
    x = item_record(r,kinds,idx)
    assert x["policy"]=="candidate" and x["static_flags"]["CanPut"]==0
    assert x["can_visitor_pickup"] is None and x["max_stack"] is None
    x = item_record(dict(r, **{KIND:"Ftr_1x1_Floor",KIND_HASH:str(label_crc("Ftr"))}),kinds,idx)
    assert x["base_kind"]=="Ftr" and x["base_kind_evidence"]=="native_label_crc32"
    x = item_record(dict(r, **{KIND:"UnitIcon_FlwCosmos",KIND_HASH:str(label_crc("Flower"))}),kinds,idx)
    assert x["max_stack_candidate"]==10
    x = item_record(dict(r, **{KIND:"Kind_Turnip",KIND_HASH:str(label_crc("Turnip")),NAME:"Kabu_100",PRICE:"100"}),kinds,idx)
    assert x["max_stack_raw_s16"]==-1 and x["max_stack_candidate"] is None
    assert x["nominal_amount"]==100 and x["nominal_unit"]=="turnip" and x["policy"]=="review"
    for bad in (dict(r,**{KIND_HASH:"0"}),dict(r,**{KIND_HASH:str(label_crc("Flower"))})):
        try: join_kind(bad,kinds,idx)
        except (ValueError,AssertionError): pass
        else: raise AssertionError("invalid native kind mapping accepted")
    assert s16(65535)==-1
    assert zlib.crc32(b"Price s32") & 0xffffffff == int(PRICE[5:],16)
    assert flag_hash("CanSetChest")=="hash_DAE27694"
    assert flag_hash("CanGift")=="hash_06012035"
    print("ADB synthetic CRC32, denomination and policy tests passed")

def jsonwrite(p, o):
    p.write_text(json.dumps(o, ensure_ascii=False, sort_keys=True, separators=(",",":"))+"\n", encoding="utf-8")

def run(root,out):
    root, out = root.resolve(),out.resolve()
    kr, ks = load_table(root,"ItemKind",189,152,{ID:2,LABEL:"text",LABEL_JP:"text",STACK:2,SECONDARY:2,**{flag_hash(n):1 for n in FLAGS}})
    ir, ins = load_table(root,"ItemParam",11178,548,{ID:2,KIND:"text",NAME:"text",KIND_HASH:4,PRICE:4})
    kinds = {r[LABEL]:rule_record(r) for r in kr}
    assert len(kinds)==189
    enum_rows=[{"bcsv_row_index":int(r["_row_index"]),"english_label":r[LABEL],
                "japanese_label":r[LABEL_JP],"english_crc32":label_crc(r[LABEL]),
                "japanese_crc32":label_crc(r[LABEL_JP]),"kind_id":int(r[ID])} for r in kr]
    assert len({x["english_crc32"] for x in enum_rows})==189
    assert len({x["japanese_crc32"] for x in enum_rows})==189
    assert [(x["bcsv_row_index"],x["english_label"]) for x in enum_rows if x["english_label"] in ("Money","Turnip","TurnipExpired")]==[(89,"Turnip"),(90,"TurnipExpired"),(134,"Money")]
    stack_model_selftest()
    secondary_counts=collections.Counter(int(k["raw_fields"][SECONDARY]) for k in kinds.values())
    assert sum(secondary_counts.values())==189
    idx = kind_crc_index(kinds)
    items = sorted((item_record(r,kinds,idx) for r in ir),key=lambda x:x["item_id"])
    assert len(items)==len({x["item_id"] for x in items})==11178
    assoc=collections.Counter(x["base_kind_evidence"] for x in items)
    assert dict(assoc)=={"exact_label_and_crc32":6076,"native_label_crc32":5102}, assoc
    flag_groups=collections.Counter(
        "/".join(str(x["static_flags"][n]) for n in ("CanSetItem","CanPut","CantTakeOver"))
        if x["static_flags"] is not None else "unresolved" for x in items)
    assert dict(flag_groups)=={"1/1/0":10087,"1/0/0":548,"0/0/0":456,"0/1/0":19,"1/0/1":64,"1/1/1":4},flag_groups
    converted=collections.defaultdict(collections.Counter)
    for x in items:
        if x["base_kind_evidence"]=="native_label_crc32":
            converted[x["original_kind"]][x["base_kind"]]+=1
    assert len(converted)==25
    assert dict(converted["Onepiece_Long"])=={"OnePiece":522,"MarineSuit":9}
    assert sum(v["Flower"] for k,v in converted.items() if k.startswith("UnitIcon_Flw"))==52
    stack_counts=collections.Counter(x["max_stack_raw_s16"] for x in items)
    assert dict(stack_counts)=={0:10808,3:4,5:2,10:183,30:26,50:36,99:1,-1:118}, stack_counts
    denom=[x for x in items if x["quantity_model"]=="denomination_item_id"]
    assert collections.Counter(x["nominal_unit"] for x in denom)=={"bell":108,"turnip":10}
    assert sorted(x["nominal_amount"] for x in denom if x["nominal_unit"]=="turnip")==list(range(10,101,10))
    assert len({x["base_kind"] for x in items})==186
    codec.selftest()
    denom_index=codec.denomination_index(denom)
    assert len(denom_index)==118
    for x in denom:
        assert codec.denomination_item_id(denom_index,x["nominal_unit"],x["nominal_amount"])==x["item_id"]
    assert codec.denomination_item_id(denom_index,"turnip",10)==2632
    assert codec.denomination_item_id(denom_index,"bell",99000)==2212
    codec_profiles=[]
    for x in items:
        mode=x["quantity_model"]
        model=("ordinary_count_low_byte_conditional" if mode=="ordinary_stack_candidate" else
               "denomination_id_lookup_only" if mode=="denomination_item_id" else "opaque")
        codec_profiles.append({"item_id":x["item_id"],"model":model,
            "ordinary_count_mask":255 if model=="ordinary_count_low_byte_conditional" else None,
            "ordinary_count_bias":1 if model=="ordinary_count_low_byte_conditional" else None,
            "requires_instance_eligibility":model=="ordinary_count_low_byte_conditional",
            "nominal_unit":x["nominal_unit"],"nominal_amount":x["nominal_amount"],
            "remaining_bits_semantics":None,"runtime_verified":False})
    assert len(codec_profiles)==11178
    codec_rules=[
        {"id":"record_layout","offset":0,"width":8,"mask":None,"native_va":["01AD5D04","0277B494"],"meaning":"u16/u8/u8/u32 little endian"},
        {"id":"ordinary_count","offset":4,"width":1,"mask":255,"native_va":["01AF02D0","01AF2BC0"],"meaning":"conditional quantity minus one"},
        {"id":"flag2_low2","offset":2,"width":1,"mask":3,"native_va":["01AFA2DC"],"meaning":None},
        {"id":"flag2_bit2","offset":2,"width":1,"mask":4,"native_va":["01AFA2DC"],"meaning":None},
        {"id":"flag2_bit5","offset":2,"width":1,"mask":32,"native_va":["01AFC110","01AE59B0"],"meaning":None},
        {"id":"free_param_bit16","offset":4,"width":4,"mask":65536,"native_va":["01B09F44"],"meaning":None},
        {"id":"turnip_denomination","offset":0,"width":2,"mask":65535,"native_va":["01AEDD20","01AEDF10","027FF9E0"],"meaning":"exact denomination item ID, conditional constructor"},
        {"id":"bell_denomination","offset":0,"width":2,"mask":65535,"native_va":["027FE840","01AED730"],"meaning":"nominal ID lookup; write transaction unresolved"}]

    # Static evidence only: no runtime outcome is derived from these fields.
    special=[x for x in items if tuple(x["static_flags"][k] for k in
             ("CanSetItem","CanPut","CantTakeOver"))==(1,0,0)]
    assert len(special)==548
    profiles=[{"item_id":x["item_id"],"base_kind":x["base_kind"],
               "static_can_set_chest":x["static_flags"]["CanSetChest"],
               "static_can_gift":x["static_flags"]["CanGift"],
               "ordinary_stack_rule_positive":int(x["max_stack_raw_s16"]>=2),
               "secondary_capacity_raw_u16":int(kinds[x["base_kind"]]["raw_fields"][SECONDARY]),
               "special_drop_candidate":int(tuple(x["static_flags"][k] for k in
                   ("CanSetItem","CanPut","CantTakeOver"))==(1,0,0)),
               "runtime_verified":False} for x in items]
    assert sum(x["special_drop_candidate"] for x in profiles)==548
    evidence=[
        ("chest_static_gate","01B14990","DAE27694","CanSetChest u8", "NATIVE_STATIC"),
        ("gift_conditional_gate","01B032D0","06012035","CanGift u8; extra instance conditions", "NATIVE_STATIC"),
        ("ordinary_stack_limit","01AF2610","4C9BA961","MultiHoldMaxNum s16", "NATIVE_STATIC"),
        ("secondary_capacity_raw","01AF2E60","0CE69142","u16; semantic name unresolved", "NATIVE_STATIC"),
        ("ordinary_stack_eligibility","01AF0020",None,"signed limit >=2; instance gate", "NATIVE_STATIC"),
        ("ordinary_count","01AF02D0",None,"context +0xC low-byte count plus one; not universal FreeParam", "NATIVE_STATIC"),
        ("ordinary_stack_compatibility","01AF28AC",None,"ID and instance gates; not actual write", "NATIVE_STATIC"),
        ("money_capacity","027FE840",None,"wallet capacity or pocket empty slot; not actual write", "NATIVE_STATIC"),
        ("turnip_value","01AF0964","718B024D","Price times parameter; not split/merge", "NATIVE_STATIC"),
        ("player_resource_selector","02583354",None,"session/player mapping; role names unresolved", "NATIVE_STATIC")]
    out.mkdir(parents=True, exist_ok=True)
    # Do not overwrite a database in use. Write to a fresh temporary directory.
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        p=Path(tmp)
        db=sqlite3.connect(p/"acnh_item_behavior.sqlite3")
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript("""
        CREATE TABLE source(path TEXT PRIMARY KEY, sha256 TEXT NOT NULL);
        CREATE TABLE item_kind_rule(label TEXT PRIMARY KEY, kind_id INTEGER UNIQUE NOT NULL,
          source_row_index INTEGER NOT NULL, stack_s16 INTEGER NOT NULL, flags_json TEXT NOT NULL, record_json TEXT NOT NULL);
        CREATE TABLE item_identity(item_id INTEGER PRIMARY KEY, internal_name TEXT NOT NULL,
          original_kind TEXT NOT NULL, base_kind TEXT REFERENCES item_kind_rule(label),
          base_kind_evidence TEXT NOT NULL, kind_label_crc32 INTEGER NOT NULL, source_row_index INTEGER NOT NULL UNIQUE,
          source_row_sha256 TEXT NOT NULL);
        CREATE TABLE item_capability(item_id INTEGER PRIMARY KEY REFERENCES item_identity(item_id),
          inventory_static_candidate INTEGER, static_flags_json TEXT, max_stack_raw_s16 INTEGER,
          max_stack_candidate INTEGER, stack_evidence TEXT NOT NULL,
          quantity_model TEXT NOT NULL, nominal_amount INTEGER, nominal_unit TEXT,
          can_inventory INTEGER, can_native_drop INTEGER, can_native_place INTEGER,
          can_spawn_dropped INTEGER, can_visitor_pickup INTEGER, can_take_home INTEGER,
          can_wrap INTEGER, can_discard INTEGER, can_storage INTEGER, max_stack INTEGER, free_param_type TEXT);
        CREATE TABLE item_delivery_policy(item_id INTEGER PRIMARY KEY REFERENCES item_identity(item_id),
          policy TEXT NOT NULL CHECK(policy IN ('candidate','review','enabled','blocked')), reasons_json TEXT NOT NULL);
        CREATE TABLE item_observation(observation_id TEXT PRIMARY KEY, item_id INTEGER REFERENCES item_identity(item_id),
          game_version TEXT NOT NULL, build_id TEXT NOT NULL, context_json TEXT NOT NULL,
          before_record_hex TEXT, after_record_hex TEXT, trace_sha256 TEXT NOT NULL, result_json TEXT NOT NULL);
        CREATE TABLE item_static_behavior_profile(item_id INTEGER PRIMARY KEY REFERENCES item_identity(item_id),
          base_kind TEXT NOT NULL REFERENCES item_kind_rule(label), static_can_set_chest INTEGER NOT NULL,
          static_can_gift INTEGER NOT NULL, ordinary_stack_rule_positive INTEGER NOT NULL,
          secondary_capacity_raw_u16 INTEGER NOT NULL CHECK(secondary_capacity_raw_u16 BETWEEN 0 AND 65535),
          special_drop_candidate INTEGER NOT NULL CHECK(special_drop_candidate IN (0,1)),
          runtime_verified INTEGER NOT NULL CHECK(runtime_verified=0));
        CREATE TABLE item_record_codec_profile(item_id INTEGER PRIMARY KEY REFERENCES item_identity(item_id),
          model TEXT NOT NULL, record_json TEXT NOT NULL);
        CREATE TABLE item_record_field_evidence(rule_id TEXT PRIMARY KEY, record_json TEXT NOT NULL);
        CREATE TABLE item_kind_label_domain(bcsv_row_index INTEGER PRIMARY KEY, english_label TEXT UNIQUE NOT NULL REFERENCES item_kind_rule(label),
          japanese_label TEXT UNIQUE NOT NULL, english_crc32 INTEGER UNIQUE NOT NULL,
          japanese_crc32 INTEGER UNIQUE NOT NULL, kind_id INTEGER UNIQUE NOT NULL);
        CREATE TABLE native_static_evidence(evidence_id TEXT PRIMARY KEY, function_va TEXT NOT NULL,
          field_crc32 TEXT, interpretation TEXT NOT NULL, evidence_level TEXT NOT NULL CHECK(evidence_level='NATIVE_STATIC'));
        CREATE INDEX static_special_drop_idx ON item_static_behavior_profile(special_drop_candidate);
        CREATE INDEX item_kind_idx ON item_identity(original_kind);
        CREATE INDEX delivery_policy_idx ON item_delivery_policy(policy);
        """)
        db.executemany("INSERT INTO source VALUES (?,?)",sorted((ks|ins).items()))
        db.executemany("INSERT INTO item_kind_rule VALUES (?,?,?,?,?,?)",
            [(k["label"],k["kind_id"],k["source_row_index"],k["stack_s16"],json.dumps(k["flags"]),json.dumps(k,ensure_ascii=False)) for k in kinds.values()])
        for x in items:
            ident=x["item_id"]
            db.execute("INSERT INTO item_identity VALUES (?,?,?,?,?,?,?,?)",
                (ident,x["internal_name"],x["original_kind"],x["base_kind"],x["base_kind_evidence"],x["kind_label_crc32"],x["source_row_index"],x["source_row_sha256"]))
            db.execute("INSERT INTO item_capability VALUES ("+",".join("?" for _ in range(9+len(RUNTIME)))+")",
                (ident,x["inventory_static_candidate"],json.dumps(x["static_flags"]) if x["static_flags"] is not None else None,
                 x["max_stack_raw_s16"],x["max_stack_candidate"],x["stack_evidence"],x["quantity_model"],x["nominal_amount"],x["nominal_unit"],*(x[n] for n in RUNTIME)))
            db.execute("INSERT INTO item_delivery_policy VALUES (?,?,?)",(ident,x["policy"],json.dumps(x["policy_reasons"])))
        db.executemany("INSERT INTO item_static_behavior_profile VALUES (?,?,?,?,?,?,?,?)",
            [(x["item_id"],x["base_kind"],x["static_can_set_chest"],x["static_can_gift"],
              x["ordinary_stack_rule_positive"],x["secondary_capacity_raw_u16"],
              x["special_drop_candidate"],x["runtime_verified"]) for x in profiles])
        db.executemany("INSERT INTO item_record_codec_profile VALUES (?,?,?)",
            [(x["item_id"],x["model"],json.dumps(x)) for x in codec_profiles])
        db.executemany("INSERT INTO item_record_field_evidence VALUES (?,?)",
            [(x["id"],json.dumps(x)) for x in codec_rules])
        db.executemany("INSERT INTO item_kind_label_domain VALUES (?,?,?,?,?,?)",
            [(x["bcsv_row_index"],x["english_label"],x["japanese_label"],x["english_crc32"],x["japanese_crc32"],x["kind_id"]) for x in enum_rows])
        db.executemany("INSERT INTO native_static_evidence VALUES (?,?,?,?,?)",evidence)
        db.commit()
        assert db.execute("SELECT count(*) FROM item_record_codec_profile").fetchone()[0]==11178
        assert db.execute("SELECT count(*) FROM item_record_field_evidence").fetchone()[0]==len(codec_rules)
        assert db.execute("SELECT count(*) FROM item_kind_label_domain").fetchone()[0]==189
        assert db.execute("SELECT count(*) FROM item_static_behavior_profile").fetchone()[0]==11178
        assert db.execute("SELECT count(*) FROM item_static_behavior_profile WHERE special_drop_candidate=1").fetchone()[0]==548
        assert db.execute("SELECT count(*) FROM item_static_behavior_profile WHERE runtime_verified<>0").fetchone()[0]==0
        assert db.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        assert db.execute("SELECT count(*) FROM item_identity").fetchone()[0]==11178
        assert db.execute("SELECT count(*) FROM item_delivery_policy WHERE policy='enabled'").fetchone()[0]==0
        assert db.execute("SELECT count(*) FROM item_capability WHERE "+" OR ".join(n+" IS NOT NULL" for n in RUNTIME)).fetchone()[0]==0
        db.close()
        jsonwrite(p/"item_capabilities_v1.json",items)
        jsonwrite(p/"item_kind_rules_v1.json",list(kinds.values()))
        jsonwrite(p/"item_delivery_catalog_v1.json",[{"item_id":x["item_id"],"policy":x["policy"],"reasons":x["policy_reasons"]} for x in items])
        jsonwrite(p/"item_kind_mapping_gaps.json",{})
        jsonwrite(p/"item_kind_subtype_mapping.json",dict(sorted(converted.items())))
        jsonwrite(p/"item_special_denominations.json",denom)
        jsonwrite(p/"item_static_behavior_profiles_v1.json",profiles)
        jsonwrite(p/"item_special_drop_candidates_v1.json",special)
        jsonwrite(p/"native_static_evidence_v1.json",[
            dict(zip(("evidence_id","function_va","field_crc32","interpretation","evidence_level"),x)) for x in evidence])
        jsonwrite(p/"item_kind_label_domains_v1.json",enum_rows)
        jsonwrite(p/"item_record_codec_profiles_v1.json",codec_profiles)
        jsonwrite(p/"item_record_field_evidence_v1.json",codec_rules)
        (p/"acnh303_item_record_codec.py").write_bytes(Path(codec.__file__).read_bytes())
        summary={"schema":"acnh-item-capability-core-v1.4","game_version":"3.0.3",
            "item_count":len(items),"kind_count":len(kinds),"kind_associations":dict(assoc),
            "kind_used_count":186,"kind_unresolved":0,"kind_join_field":KIND_HASH,
            "secondary_capacity_kind_raw_counts":dict(secondary_counts),
            "codec_profile_counts":dict(collections.Counter(x["model"] for x in codec_profiles)),
            "codec_field_evidence_count":len(codec_rules),"denomination_lookup_verified":len(denom_index),
            "kind_label_domain_count":len(enum_rows),"ordinary_stack_model_cases":sum(n*n for n in (3,5,10,30,50,99)),
            "static_behavior_profile_count":len(profiles),"special_drop_candidate_count":len(special),
            "native_static_evidence_count":len(evidence),
            "static_chest_counts":dict(collections.Counter(x["static_can_set_chest"] for x in profiles)),
            "static_gift_counts":dict(collections.Counter(x["static_can_gift"] for x in profiles)),
            "stack_s16_counts":dict(stack_counts),"special_denomination_count":len(denom),
            "flag_groups":dict(flag_groups),"policy_counts":dict(collections.Counter(x["policy"] for x in items)),
            "runtime_verified":False,"runtime_capability_fields_all_null":True,
            "source_sha256":ks|ins,"files":{f.name:sha(f.read_bytes()) for f in sorted(p.iterdir())}}
        jsonwrite(p/"manifest.json",summary)
        for f in sorted(p.iterdir()):
            f.replace(out/f.name)
    print(json.dumps(summary,ensure_ascii=False,indent=2))

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,default=Path("."))
    parser.add_argument("--out",type=Path)
    parser.add_argument("--selftest",action="store_true")
    a=parser.parse_args()
    if a.selftest: selftest()
    else:
        if a.out is None: parser.error("--out required")
        run(a.root,a.out)
