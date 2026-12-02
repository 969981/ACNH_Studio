#!/usr/bin/env python3
"""Inspect exact native caller windows, short getter bodies and relocated vtables."""
import argparse,hashlib,json,struct,sys
from pathlib import Path
BASE=0x100000
def main():
    p=argparse.ArgumentParser();p.add_argument("--upstream",type=Path,required=True);p.add_argument("--out",type=Path,required=True);a=p.parse_args()
    sys.path.insert(0,str(a.upstream/"Scripts"))
    from acnh303_r100_nso_decode import decode
    from acnh303_round11_elf_xref import parse_elf,get_bytes_va
    from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
    elf,nso,mapped,segments,raw,tags,rel=decode(a.upstream)
    sha=lambda b:hashlib.sha256(b).hexdigest()
    assert sha(elf)=="145903c25d37a7c90e8818440bcf462b3dca490e11e45cf435605ab00d709664"
    assert sha(nso)=="68c7fbeda353f8e4a283eac6a9b99e713e72a327048214bf6a4e7214616b87c1"
    start,code=mapped[0];es=parse_elf(elf);base=min(s["vaddr"] for s in es)&~0xfff;ex=[s for s in es if s["flags"]&1]
    for i in range(0,len(code),4096):
        b=code[i:i+4096];assert get_bytes_va(elf,ex,base+start+i,len(b))==b
    md=Cs(CS_ARCH_ARM64,CS_MODE_ARM);md.detail=True
    def hx(v):return f"0x{v+BASE:08X}"
    def window(lo,hi):
        return [{"va":hx(i.address),"raw":bytes(i.bytes).hex(),"op":i.mnemonic+" "+i.op_str} for i in md.disasm(raw(lo-BASE,hi-lo),lo-BASE)]
    regions={"message_methods":(0x01c130e0,0x01c136f0),"caller_a":(0x02bd1760,0x02bd19c0),"caller_b":(0x0358a900,0x0358ab60)}
    windows={name:window(*r) for name,r in regions.items()}
    # Recover real relative targets in nearby vtable storage; record raw words separately.
    tables=[]
    for addr in range(0x04a3fa40,0x04a3fc80,8):
        r=rel.get(addr-BASE,{})
        target=r.get("addend") if r.get("symbol")==0 and r.get("type") in ("RELR",1027) else None
        try:word=raw(addr-BASE,8).hex()
        except ValueError:word=None
        tables.append({"slot":hex(addr),"raw":word,"relocation":r,"target":hx(target) if isinstance(target,int) else None})
    # Exact caller branch encodings, not nearest-address ownership.
    target=0x01c13270
    calls=[]
    for name in ("caller_a","caller_b"):
        for row in windows[name]:
            w=int.from_bytes(bytes.fromhex(row["raw"]),"little")
            if w&0xfc000000!=0x94000000:continue
            imm=w&0x3ffffff;imm-=1<<26 if imm&(1<<25) else 0
            if int(row["va"],16)+imm*4==target:calls.append(row["va"])
    assert len(calls)==32,len(calls)
    getter_addresses=[0x01c131c4,0x01c13248,0x01c135b8,0x01c1363c,0x01c136dc]
    # Verify each actual getter and address point (+0x10) against the original relocations.
    domains={"BodyParts":(0x04a3fac0,0x01c131c4,0x04178668),
             "FabricParts":(0x04a3fae8,0x01c13248,0x0417867d),
             "BodyColor":(0x04a3fb38,0x01c135b8,0x04178694),
             "FabricColor":(0x04a3fb60,0x01c1363c,0x041786a9),
             "CmnFabricCategory":(0x04a3fbb0,0x01c136dc,0x041786c0)}
    from acnh303_round11_elf_xref import adrp_target,adr_target,add_imm
    def relative(slot):
        r=rel.get(slot-BASE,{})
        return r.get("addend") if r.get("symbol")==0 and r.get("type") in ("RELR",1027) else None
    addresses={}
    for name,(vtable,getter,literal) in domains.items():
        assert relative(vtable+16)==getter-BASE
        words=struct.unpack("<III",raw(getter-BASE,12))
        assert words[2]==0xd65f03c0 and words[0]&31==0 and words[1]&31==0 and (words[1]>>5)&31==0
        add=add_imm(words[1]);assert add and adrp_target(words[0],getter-BASE)+add["imm"]==literal-BASE
        token=("STR_Remake_"+name).encode()+b"\0";assert raw(literal-BASE,len(token))==token
        addresses[vtable-BASE]=name
    # Identify constructor/materialization references to each address point, including
    # data-backed pointers. Retain exact instruction windows; no inferred object ownership.
    from collections import defaultdict
    refs=defaultdict(list);datarefs=defaultdict(list)
    for slot,r in rel.items():
        if r.get("symbol")==0 and r.get("type") in ("RELR",1027) and r.get("addend") in addresses:
            datarefs[addresses[r["addend"]]].append(hx(slot))
    # Include relocated Itanium vtable headers, not just exact address points.
    symbol_candidates=defaultdict(list)
    for address,name in addresses.items():
        for delta in (-16,-8,0,8,16):
            # +16 is the verified getter slot and a possible Itanium address point.
            # Do not assert object identity from this layout hypothesis alone.
            symbol_candidates[address+delta].append({"domain":name,"table_relative_offset":delta,"address_point_delta":16-delta})
    got_candidates={}
    for slot,r in rel.items():
        if r.get("symbol")==0 and r.get("type") in ("RELR",1027) and r.get("addend") in symbol_candidates:
            got_candidates[slot]=symbol_candidates[r["addend"]]
    print("REMAKE_VTABLE_GOT",json.dumps({hx(k):v for k,v in got_candidates.items()}))
    indirect=defaultdict(list)
    pages={v&~4095 for v in set(symbol_candidates)|set(got_candidates)}
    for j,(word,) in enumerate(struct.iter_unpack("<I",code)):
        pc=start+4*j
        adr=adr_target(word,pc)
        if adr in symbol_candidates:
            for candidate in symbol_candidates[adr]:indirect[candidate["domain"]].append({"va":hx(pc),"kind":"adr_symbol",**candidate,"window":window(pc+BASE-8,pc+BASE+40)})
        page=adrp_target(word,pc)
        if page not in pages:continue
        rd=word&31
        for step in range(1,9):
            off=(j+step)*4
            if off+4>len(code):break
            q=struct.unpack_from("<I",code,off)[0]
            if q&0x7c000000==0x14000000 or q&0xfffffc1f in (0xd61f0000,0xd63f0000,0xd65f0000):break
            if q&0x9f000000==0x90000000 and q&31==rd:break
            if (q>>5)&31!=rd:continue
            if q&0xffc00000==0xf9400000:
                slot=page+((q>>10)&4095)*8
                for candidate in got_candidates.get(slot,[]):
                    indirect[candidate["domain"]].append({"va":hx(pc),"load_va":hx(pc+step*4),"got":hx(slot),"kind":"got_ldr",**candidate,"window":window(pc+BASE-8,pc+BASE+step*4+48)})
                if q&31==rd:break
            add=add_imm(q)
            if not add:continue
            target=page+add["imm"]
            for candidate in symbol_candidates.get(target,[]):
                indirect[candidate["domain"]].append({"va":hx(pc),"add_va":hx(pc+step*4),"kind":"adrp_symbol",**candidate,"window":window(pc+BASE-8,pc+BASE+step*4+48)})
            if target in addresses:
                refs[addresses[target]].append({"va":hx(pc),"add_va":hx(pc+step*4),"kind":"adrp_add","window":window(pc+BASE-8,pc+BASE+step*4+40)})
            if q&31==rd:break
    print("REMAKE_VPTR_REFS",json.dumps({k:{"count":len(refs[k]),"locations":[r["va"] for r in refs[k]],"data_slots":datarefs[k]} for k in domains}))
    print("REMAKE_INDIRECT_REFS",json.dumps({k:{"count":len(indirect[k]),"locations":[r["va"] for r in indirect[k]]} for k in domains}))
    for name in ("BodyColor","FabricColor"):
        print("REMAKE_VPTR_SAMPLES",name,json.dumps((refs[name]+indirect[name])[:12]))
    # Conservative straight-line value flow from each materialization to an exact
    # STR/STUR/STP. An address reference alone is not a constructor or caller proof.
    from capstone.arm64_const import ARM64_OP_REG, ARM64_OP_MEM, ARM64_OP_IMM
    def xreg(n):
        return n if n.startswith("x") and n[1:].isdigit() and int(n[1:])<31 else None
    def probe_store(candidate):
        seed=int(candidate.get("load_va",candidate.get("add_va",candidate["va"])),16)-BASE
        ins=list(md.disasm(raw(seed,4),seed))
        if len(ins)!=1 or not ins[0].operands or ins[0].operands[0].type!=ARM64_OP_REG:return []
        reg=xreg(ins[0].reg_name(ins[0].operands[0].reg))
        if not reg:return []
        # Track table-relative offsets instead of assuming a vtable address point.
        values={reg:candidate["table_relative_offset"]}
        stores=[]
        for pc in range(seed+4,min(seed+4*25,start+len(code)),4):
            decoded=list(md.disasm(raw(pc,4),pc))
            if len(decoded)!=1:break
            i=decoded[0];m=i.mnemonic;o=i.operands
            if m.startswith(("b.","cb","tb")) or m in ("b","bl","blr","br","ret","eret","brk"):break
            if m in ("str","stur","stp") and len(o) in (2,3) and o[-1].type==ARM64_OP_MEM and not i.writeback:
                mem=o[-1].mem
                if not mem.index:
                    base_reg=i.reg_name(mem.base)
                    for k,operand in enumerate(o[:-1]):
                        if operand.type!=ARM64_OP_REG:continue
                        src=xreg(i.reg_name(operand.reg))
                        if src in values:
                            stores.append({"domain":candidate["domain"],"seed_va":hx(seed),"store_va":hx(pc),"raw":bytes(i.bytes).hex(),"op":m+" "+i.op_str,"source_reg":src,"base_reg":base_reg,"object_offset":mem.disp+8*k,"table_relative_offset":values[src],"matches_getter_slot":values[src]==16,"window":window(seed+BASE,pc+BASE+4)})
            prior=dict(values)
            try:
                _,writes=i.regs_access()
            except Exception:break
            for r in writes:
                n=i.reg_name(r)
                if n.startswith("w") and n[1:].isdigit():n="x"+n[1:]
                values.pop(n,None)
            if m in ("mov","add","sub") and len(o)>=2 and o[0].type==ARM64_OP_REG and o[1].type==ARM64_OP_REG:
                dest=xreg(i.reg_name(o[0].reg));src=xreg(i.reg_name(o[1].reg))
                if dest and src in prior:
                    if m=="mov" and len(o)==2:values[dest]=prior[src]
                    elif len(o)==3 and o[2].type==ARM64_OP_IMM:
                        word=int.from_bytes(i.bytes,"little")
                        add=add_imm(word) if m=="add" else add_imm(word^0x40000000)
                        if add:values[dest]=prior[src]+(add["imm"] if m=="add" else -add["imm"])
            if not values:break
        return stores
    stores={}
    for domain in domains:
        unique={}
        for candidate in indirect[domain]:
            for row in probe_store(candidate):
                key=(row["seed_va"],row["store_va"],row["source_reg"],row["object_offset"],row["table_relative_offset"])
                unique[key]=row
        stores[domain]=list(unique.values())
    print("REMAKE_VPTR_STORE_SUMMARY",json.dumps({k:{"count":len(v),"getter_slot_stores":sum(x["matches_getter_slot"] for x in v),"samples":[{a:b for a,b in x.items() if a!="window"} for x in v[:16]]} for k,v in stores.items()}))
    # Exact per-call index and object offsets, independently from getter count.
    call_args=[]
    for name in ("caller_a","caller_b"):
        for i,row in enumerate(windows[name]):
            if row["va"] not in calls:continue
            prior=windows[name][i-3:i]
            call_args.append({"call":row["va"],"group":name,"args":prior})
    print("REMAKE_CALL_ARGS",json.dumps(call_args))
    # Cross-check the first BodyColor/FabricColor member in each caller family.
    # This verifies identical relative offsets, not enclosing-function identity.
    member_pairs=[
        ("BodyColor","caller_a",0x02BCCAA4,0x02BD17F0,0x298),
        ("BodyColor","caller_b",0x035866A8,0x0358A990,0x268),
        ("FabricColor","caller_a",0x02BCD098,0x02BD18D0,0xdd8),
        ("FabricColor","caller_b",0x03586C9C,0x0358AA70,0xda8),
    ]
    member_matches=[]
    for domain,group,store,call,offset in member_pairs:
        matching=[r for r in stores[domain] if int(r["store_va"],16)==store and
                  r["base_reg"]=="x19" and r["object_offset"]==offset and r["table_relative_offset"]==0]
        assert len(matching)==1,(domain,group,matching)
        args=next(r["args"] for r in call_args if int(r["call"],16)==call and r["group"]==group)
        adds=[add_imm(int.from_bytes(bytes.fromhex(r["raw"]),"little")) for r in args]
        assert {"rd":0,"rn":19,"imm":offset} in adds,(domain,group,args)
        assert any(int.from_bytes(bytes.fromhex(r["raw"]),"little")==0x2a1f03e2 for r in args),(domain,group,args)
        table,getter,_=domains[domain]
        assert relative(table+16)==getter-BASE
        member_matches.append({"domain":domain,"caller_group":group,"store_va":hx(store-BASE),
            "call_va":hx(call-BASE),"object_offset":offset,"index":0,"stored_table":hex(table),
            "getter_slot_offset":16,"getter":hex(getter),"relative_offset_match_verified":True})
    print("REMAKE_MEMBER_OFFSET_MATCHES",json.dumps(member_matches))

    # Print concise native evidence to CI log for subsequent independent review.
    print("REMAKE_GETTERS",json.dumps({hex(x):window(x-8,x+24) for x in getter_addresses}))
    print("REMAKE_VTABLES",json.dumps(tables))
    print("REMAKE_CALLER_A",json.dumps(windows["caller_a"][:48]))
    print("REMAKE_CALLER_B",json.dumps(windows["caller_b"][:48]))
    a.out.mkdir(parents=True,exist_ok=False)
    report={"schema":"acnh-remake-getter-proof-candidates-v2","elf_sha256":sha(elf),"nso_sha256":sha(nso),"windows":windows,"vtable_slots":tables,"direct_calls":calls,"getter_domains":domains,"getter_domains_verified":True,"vptr_materializations":dict(refs),"vptr_data_refs":dict(datarefs),"vtable_got_candidates":{hx(k):v for k,v in got_candidates.items()},"indirect_vptr_candidates":dict(indirect),"vptr_store_candidates":stores,"first_member_offset_matches":member_matches,"call_arguments":call_args,"member_ownership_verified":False,"runtime_verified":False}
    (a.out/"native-getters.json").write_text(json.dumps(report,indent=2)+"\n")
if __name__=="__main__":main()
