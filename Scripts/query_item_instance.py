#!/usr/bin/env python3
"""Read-only typed static instance profile query; no game operations."""
import argparse,json,sqlite3
from contextlib import closing
from pathlib import Path
from catalog_api import sha
def query(path,manifest,item_id,field=False):
    m=json.loads(Path(manifest).read_text())
    if m.get("item_instance_scope_gate") is not True or sha(Path(path))!=m["sqlite_sha256"]:
        raise ValueError("instance database digest/scope mismatch")
    if type(item_id) is not int or not 0<=item_id<=65535:raise ValueError("invalid ID")
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True)) as db:
        db.row_factory=sqlite3.Row;db.execute("PRAGMA query_only=ON")
        sql="SELECT * FROM field_flower_instance_profile WHERE plant_id=?" if field else "SELECT * FROM item_instance_profile WHERE item_id=?"
        row=db.execute(sql,(item_id,)).fetchone()
        return {"scope":"static_field_flower" if field else "static_inventory","runtime_verified":False,"profile":dict(row) if row else None}
def inspect_record(path,manifest,record_hex,context):
    """Inspect an offline record. Static candidates are not live-game permissions."""
    if context not in ("inventory","field_flower"):
        raise ValueError("explicit inventory or field_flower context required")
    if not isinstance(record_hex,str) or len(record_hex)!=16 or any(c not in "0123456789abcdefABCDEF" for c in record_hex):
        raise ValueError("record must contain exactly 16 hexadecimal characters")
    raw=bytes.fromhex(record_hex)
    item_id=int.from_bytes(raw[:2],"little")
    word=int.from_bytes(raw[4:],"little")
    result=query(path,manifest,item_id,field=context=="field_flower")
    profile=result["profile"]
    fields={}
    if profile is not None and item_id!=0xfffe:
        if context=="field_flower":
            fields["flower"]={"gene_byte":word&255,"genes":[(0,1,1,2)[(word>>(2*i))&3] for i in range(4)],
                "counter":(word>>8)&31,"slots":(word>>13)&1023,"status":bool(word&0x800000),
                "gold":bool(word&0x1000000),"unknown":word&0xfe000000}
        else:
            limit=profile.get("stack_limit")
            if profile.get("quantity_model")=="ordinary_count_low_byte_conditional" and limit in (3,5,10,30,50,99):
                quantity=(word&255)+1
                fields["quantity"]={"value":quantity if quantity<=limit else None,"limit":limit,"valid":quantity<=limit}
            if profile.get("counter_eligible")==1:
                count=(word>>16)&1023
                limit=profile.get("effective_limit")
                fields["counter"]={"value":count,"effective_limit":limit,
                    "remaining":limit-count if isinstance(limit,int) and limit>0 else None}
            count=profile.get("remake_count_b")
            if isinstance(count,int) and count>=1 and profile.get("native_parameter_type") in ("Ftr","Tool","Smartphone","SettingLadder"):
                fields["remake"]={"body":word&7,"mode":(word>>3)&3,"value":(word>>5)&255,
                    "unknown":(word>>13)&7,"ability":profile.get("remake_ability"),"body_count":profile.get("remake_count_a"),"fabric_count":count}
    return {**result,"record":{"hex":raw.hex(),"item_id":item_id,"flag2":raw[2],"flag3":raw[3],"free_param":word},
            "context":context,"context_source":"caller","fields":fields,"write_allowed":False}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--db",type=Path,required=True);p.add_argument("--manifest",type=Path,required=True)
    g=p.add_mutually_exclusive_group(required=True);g.add_argument("--item-id",type=int);g.add_argument("--record-hex")
    p.add_argument("--field",action="store_true");p.add_argument("--context",choices=("inventory","field_flower"))
    a=p.parse_args()
    if a.record_hex is not None:
        if a.field or a.context is None:p.error("--record-hex requires explicit --context and does not accept --field")
        result=inspect_record(a.db,a.manifest,a.record_hex,a.context)
    else:
        if a.context is not None:p.error("--context is only used with --record-hex")
        result=query(a.db,a.manifest,a.item_id,a.field)
    print(json.dumps(result,ensure_ascii=False,indent=2))
