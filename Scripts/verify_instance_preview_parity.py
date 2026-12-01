#!/usr/bin/env python3
"""Compare full Rust/C# preview results against pinned upstream Python primitives."""
import argparse
import dataclasses
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--db",required=True)
    p.add_argument("--manifest",required=True)
    p.add_argument("--vectors",required=True)
    p.add_argument("--rust",required=True)
    p.add_argument("--csharp",required=True)
    a=p.parse_args()
    sys.path.insert(0,str(Path(a.vectors).resolve()))
    from acnh303_item_record_codec import ItemRecord
    from acnh303_tool_counter_codec import set_count,add_count,clear_count
    from acnh303_remake_codec import encode
    from acnh303_flower_instance_codec import FlowerRecord,encode_genes
    from instance_body_preview import with_body
    rows=[]
    def add(r,context,kind,expected=None,mask=0,**kwargs):
        raw=r.encode()
        req={"record_hex":raw.hex(),"context":context,"operation":{"kind":kind,**kwargs}}
        if expected is None:
            rows.append((req,None))
            return
        changed=r.free_param^expected.free_param
        assert not changed & ~mask
        b=expected.encode()
        assert raw[:4]==b[:4]
        rows.append((req,{"context":context,"before":dataclasses.asdict(r),"after":dataclasses.asdict(expected),
             "before_hex":raw.hex(),"after_hex":b.hex(),"allowed_mask":mask,"changed_mask":changed,
             "changes":[{"offset":i,"before":x,"after":y} for i,(x,y) in enumerate(zip(raw,b)) if x!=y],
             "runtime_verified":False,"write_allowed":False}))
    def rec(i,w):return ItemRecord(i,165,90,w)
    def replace_word(r,w):return dataclasses.replace(r,free_param=w)
    with sqlite3.connect(Path(a.db).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for i,model,limit,counter,count,cap,typ,body_count in db.execute(
                "SELECT item_id,quantity_model,stack_limit,counter_eligible,remake_count_b,remake_ability,native_parameter_type,remake_count_a FROM item_instance_profile ORDER BY item_id"):
            if i==0xfffe:continue
            if model=="ordinary_count_low_byte_conditional" and limit in (3,5,10,30,50,99):
                r=rec(i,0xfc00aa00)
                for q in (1,limit):
                    add(r,"inventory","quantity",r.with_ordinary_quantity(q,limit,instance_eligible=True),255,value=q)
                add(r,"inventory","quantity",value=limit+1)
            if counter:
                r=rec(i,0x80050000)
                for n in (0,7,1023):
                    add(r,"inventory","set_counter",set_count(r,n,eligible=True),0x03ff0000,value=n)
                add(r,"inventory","add_counter",add_count(r,999,eligible=True),0x03ff0000,delta=999)
                add(r,"inventory","clear_counter",clear_count(r,eligible=True),0x03ff0000)
                add(r,"inventory","set_counter",value=1024)
                add(r,"field_flower","set_counter",value=7)
            if isinstance(body_count,int) and 1<=body_count<=8 and typ in ("Ftr","Tool","Smartphone","SettingLadder"):
                r=rec(i,0xabcdffff)
                for idx in range(body_count):
                    add(r,"inventory","set_body",with_body(r,idx,body_count,typ,context=True),7,index=idx)
                add(r,"inventory","set_body",index=body_count)
                add(r,"field_flower","set_body",index=0)
                if count is not None and count>=1:
                    for body,mode,value,special in ((0,0,0,False),(body_count-1,0,count-1,False),(body_count,0,0,False),(0,0,count,False),(0,1,255,False),(0,2,8,True)):
                        try:
                            b=with_body(r,body,body_count,typ,context=True)
                            w=encode(b.free_param&65535,mode,value,count,cap,eligible=True,special=special)
                            z=replace_word(b,(b.free_param&0xffff0000)|w)
                        except ValueError:z=None
                        add(r,"inventory","remake_combined",z,0x1fff,body=body,mode=mode,value=value,special=special)
            else:
                add(rec(i,0xabcdffff),"inventory","set_body",index=0)
            if count is not None and count>=1 and typ in ("Ftr","Tool","Smartphone","SettingLadder"):
                r=rec(i,0xabcdffff)
                for mode,value,special in ((0,0,False),(0,count-1,False),(0,count,False),(1,255,False),(2,99,False),(2,8,True),(2,9,True)):
                    try:
                        w=encode(r.free_param&65535,mode,value,count,cap,eligible=True,special=special)
                        z=replace_word(r,(r.free_param&0xffff0000)|w)
                    except ValueError:z=None
                    add(r,"inventory","remake",z,0x1ff8,mode=mode,value=value,special=special)
        for (i,) in db.execute("SELECT plant_id FROM field_flower_instance_profile ORDER BY plant_id"):
            r=rec(i,0xfe00003f); f=FlowerRecord(i,r.flag2,r.flag3,r.free_param)
            def cv(z):return replace_word(r,z.free_param)
            genes=[0,1,2,1]
            add(r,"field_flower","flower_genes",cv(f.with_gene_byte(encode_genes(genes))),255,genes=genes)
            add(r,"field_flower","increment_flower_counter",cv(f.increment_counter()),0x1f00)
            add(r,"field_flower","set_flower_slot",cv(f.set_slot(9)),0x7fe000,slot=9)
            add(r,"field_flower","clear_flower_score",cv(f.clear_score_state()),0x7fff00)
            add(r,"field_flower","set_flower_slot",slot=10)
            add(r,"inventory","flower_genes",genes=genes)
    add(rec(0xfffe,0),"inventory","quantity",value=1)
    rows.extend([
        ({"record_hex":"bad","context":"inventory","operation":{"kind":"clear_counter"}},None),
        ({"record_hex":"3408a55a00000580","context":"inventory","operation":{"kind":"clear_counter","extra":1}},None),
        ({"record_hex":"3408a55a00000580","context":"inventory","operation":{"kind":"set_counter"}},None),
        ({"record_hex":"3408a55a00000580","context":"inventory","operation":{"kind":"set_counter","value":-1}},None),
    ])
    for kind,context in (("increment_flower_counter","field_flower"),("clear_flower_score","field_flower")):
        rows.append(({"record_hex":rec(60279,0).encode().hex(),"context":context,"operation":{"kind":kind,"extra":1}},None))
    data="".join(json.dumps(req,separators=(",",":"))+"\n" for req,_ in rows)
    commands={
        "rust":[a.rust,a.db,a.manifest,"--instance-preview-batch"],
        "csharp":["dotnet",a.csharp,a.db,a.manifest,"--preview-batch"],
    }
    accepted=sum(expected is not None for _,expected in rows)
    for name,command in commands.items():
        proc=subprocess.run(command,input=data,text=True,encoding="utf-8",capture_output=True,check=True,timeout=300)
        result=[json.loads(line) for line in proc.stdout.splitlines()]
        assert len(result)==len(rows),(name,len(result),len(rows),proc.stderr)
        for n,((req,expected),actual) in enumerate(zip(rows,result)):
            if expected is None:
                assert actual.get("ok") is False,(name,n,req,actual)
            else:
                assert actual=={"ok":True,"result":expected},(name,n,req,actual,expected)
        print(f"{name}: {len(rows)} preview cases ({accepted} accepted, {len(rows)-accepted} rejected), full response parity")
    print("Three-language offline editor preview parity passed")
if __name__=="__main__":main()
