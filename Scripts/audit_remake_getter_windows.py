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
    md=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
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
        for delta in (-16,-8,0):
            symbol_candidates[address+delta].append({"domain":name,"address_point_delta":-delta})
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
    # Exact per-call index and object offsets, independently from getter count.
    call_args=[]
    for name in ("caller_a","caller_b"):
        for i,row in enumerate(windows[name]):
            if row["va"] not in calls:continue
            prior=windows[name][i-3:i]
            call_args.append({"call":row["va"],"group":name,"args":prior})
    print("REMAKE_CALL_ARGS",json.dumps(call_args))
    # Print concise native evidence to CI log for subsequent independent review.
    print("REMAKE_GETTERS",json.dumps({hex(x):window(x-8,x+24) for x in getter_addresses}))
    print("REMAKE_VTABLES",json.dumps(tables))
    print("REMAKE_CALLER_A",json.dumps(windows["caller_a"][:48]))
    print("REMAKE_CALLER_B",json.dumps(windows["caller_b"][:48]))
    a.out.mkdir(parents=True,exist_ok=False)
    report={"schema":"acnh-remake-getter-proof-candidates-v1","elf_sha256":sha(elf),"nso_sha256":sha(nso),"windows":windows,"vtable_slots":tables,"direct_calls":calls,"getter_domains":domains,"getter_domains_verified":True,"vptr_materializations":dict(refs),"vptr_data_refs":dict(datarefs),"vtable_got_candidates":{hx(k):v for k,v in got_candidates.items()},"indirect_vptr_candidates":dict(indirect),"call_arguments":call_args,"member_ownership_verified":False,"runtime_verified":False}
    (a.out/"native-getters.json").write_text(json.dumps(report,indent=2)+"\n")
if __name__=="__main__":main()
