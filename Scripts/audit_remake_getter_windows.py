#!/usr/bin/env python3
"""Inspect exact native caller windows, short getter bodies and relocated vtables."""
import argparse,hashlib,json,struct,sys
from pathlib import Path
BASE=0x100000
def main():
    p=argparse.ArgumentParser();p.add_argument("--upstream",type=Path,required=True);p.add_argument("--out",type=Path,required=True);p.add_argument("--native-mapping",type=Path);p.add_argument("--secondary-mapping",type=Path);p.add_argument("--secondary-records",type=Path);p.add_argument("--message-dispatch",type=Path);a=p.parse_args()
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
    # Recover the entire caller layout from actual instruction operands, including
    # register-form ADDs whose offsets are materialized with MOV Wn,#imm.
    def decode_at(va):
        ins=list(md.disasm(raw(va-BASE,4),va-BASE))
        assert len(ins)==1,hex(va)
        return ins[0]
    def reg_name(i,o):
        return i.reg_name(o.reg) if o.type==ARM64_OP_REG else None
    def canonical(r):
        return "x"+r[1:] if r and r.startswith("w") and r[1:].isdigit() else r
    def last_def(va,reg,lower):
        for pc in range(va-4,lower-1,-4):
            i=decode_at(pc)
            if i.mnemonic.startswith(("b.","cb","tb")) or i.mnemonic in ("b","bl","blr","br","ret"):break
            if reg in {canonical(i.reg_name(r)) for r in i.regs_access()[1]}:return pc,i
        return None
    def immediate_def(va,reg,lower):
        found=last_def(va,reg,lower)
        assert found is not None,(hex(va),reg)
        pc,i=found;o=i.operands
        assert i.mnemonic=="mov" and len(o)==2 and canonical(reg_name(i,o[0]))==reg,(hex(pc),i.mnemonic,i.op_str)
        if o[1].type==ARM64_OP_IMM:return o[1].imm,hx(pc-BASE)
        assert reg_name(i,o[1]) in ("wzr","xzr"),(hex(pc),i.op_str)
        return 0,hx(pc-BASE)
    array_calls=[]
    for row in call_args:
        va=int(row["call"],16)
        lower=va-24
        pc,i=last_def(va,"x0",lower)
        o=i.operands
        assert i.mnemonic=="add" and len(o)==3 and reg_name(i,o[0])=="x0" and reg_name(i,o[1])=="x19",(hex(pc),i.op_str)
        source=None
        if o[2].type==ARM64_OP_IMM:
            add=add_imm(int.from_bytes(i.bytes,"little"));assert add
            offset=add["imm"]
        else:
            assert o[2].type==ARM64_OP_REG and not o[2].shift.value and not o[2].ext
            offset,source=immediate_def(pc,canonical(reg_name(i,o[2])),lower)
        index,index_va=immediate_def(va,"x2",lower)
        array_calls.append({"group":row["group"],"call":row["call"],"offset":offset,"index":index,"offset_va":hx(pc-BASE),"offset_constant_va":source,"index_va":index_va,"window":window(lower,va+4)})
    for group,base_offset in (("caller_a",0x298),("caller_b",0x268)):
        rows=[r for r in array_calls if r["group"]==group]
        assert len(rows)==16
        for n,row in enumerate(rows):
            assert row["index"]==n%8 and row["offset"]==base_offset+n*0x168,(group,n,row)
            row["domain_candidate"]="BodyColor" if n<8 else "FabricColor"
    print("REMAKE_ARRAY_CALLS",json.dumps([{k:v for k,v in r.items() if k!="window"} for r in array_calls]))
    # Inspect exact construction neighborhoods. Do not propagate table identity
    # through an unproven branch or mistake a matching offset for a vptr write.
    construction_windows=[]
    for domain,group,store,call,offset in member_pairs:
        end=store+0x5f0
        expected={offset+i*0x168:i for i in range(8)}
        matches=[]
        for pc in range(store,end,4):
            i=decode_at(pc);o=i.operands
            if i.mnemonic not in ("str","stur","stp") or len(o) not in (2,3) or o[-1].type!=ARM64_OP_MEM or i.writeback:continue
            mem=o[-1].mem
            if i.reg_name(mem.base)!="x19" or mem.index:continue
            for k,operand in enumerate(o[:-1]):
                src=reg_name(i,operand)
                off=mem.disp+8*k
                if src and xreg(src) and off in expected:
                    matches.append({"index":expected[off],"offset":off,"va":hx(pc-BASE),"op":i.mnemonic+" "+i.op_str,"raw":bytes(i.bytes).hex(),"source_reg":src})
        construction_windows.append({"domain":domain,"group":group,"start":hex(store),"end":hex(end),"direct_offset_store_candidates":matches,"window":window(store,end)})
    print("REMAKE_ARRAY_CONSTRUCTION_CANDIDATES",json.dumps([{k:v for k,v in r.items() if k!="window"} for r in construction_windows]))
    # Independently join each actual store with the decoded caller argument.
    # Preserve register clobber and branch evidence instead of treating AAPCS64
    # callee-saved registers as proof across arbitrary control flow.
    joined=[]
    for block in construction_windows:
        domain,group=block["domain"],block["group"]
        rows=sorted(block["direct_offset_store_candidates"],key=lambda r:r["index"])
        assert len(rows)==8 and [r["index"] for r in rows]==list(range(8)),(domain,group,rows)
        first=next(r for r in member_matches if r["domain"]==domain and r["caller_group"]==group)
        seed=next(r for r in stores[domain] if r["store_va"]==first["store_va"])
        assert seed["source_reg"]==rows[0]["source_reg"]
        source=seed["source_reg"]
        assert source in ("x20","x23","x24")
        prior=int(seed["store_va"],16)
        cumulative=[]
        for row in rows:
            va=int(row["va"],16)
            assert row["source_reg"]==source
            call=next(r for r in array_calls if r["group"]==group and r["domain_candidate"]==domain and r["index"]==row["index"])
            assert call["offset"]==row["offset"]
            clobbers=[];branches=[];call_sites=[]
            for pc in range(prior,va,4):
                i=decode_at(pc);m=i.mnemonic
                writes={canonical(i.reg_name(r)) for r in i.regs_access()[1]}
                if writes & {source,"x19"}:
                    clobbers.append({"va":hx(pc-BASE),"op":m+" "+i.op_str,"writes":sorted(writes & {source,"x19"})})
                if m in ("bl","blr"):call_sites.append({"va":hx(pc-BASE),"op":m+" "+i.op_str})
                elif m.startswith(("b.","cb","tb")) or m in ("b","br","ret","eret","brk"):
                    branches.append({"va":hx(pc-BASE),"op":m+" "+i.op_str})
            cumulative.extend(clobbers)
            joined.append({"domain":domain,"group":group,"index":row["index"],"offset":row["offset"],
                "store":row,"call":call,"seed_store":seed["store_va"],"source_reg":source,
                "relative_offset_match_verified":True,"interval_register_clobbers":clobbers,
                "cumulative_register_clobbers":list(cumulative),"interval_branches":branches,
                "interval_calls":call_sites,"linear_register_preserved":not cumulative,
                "full_cfg_identity_verified":False})
            prior=va
    assert len(joined)==32
    print("REMAKE_ARRAY_JOIN",json.dumps([{k:v for k,v in r.items() if k not in ("store","call")} | {"store_va":r["store"]["va"],"call_va":r["call"]["call"]} for r in joined]))
    # Verify the shared message method's exact virtual-dispatch instructions.
    method_window=window(0x01c13270,0x01c135b8)
    dispatch=[r for r in method_window if r["op"].startswith(("blr ","br "))]
    print("REMAKE_MESSAGE_DISPATCH_WINDOW",json.dumps(method_window))
    # The first method ends at the next observed function prologue; distinguish
    # its two indirect calls from the adjacent method's tail dispatch.
    message_core=window(0x01c13270,0x01c13540)
    core_by_va={int(r["va"],16):r for r in message_core}
    exact_dispatch={
        0x01c1328c:"f30300aa", # mov x19,x0
        0x01c132f0:"680240f9", # ldr x8,[x19]
        0x01c132f4:"e00313aa", # mov x0,x19
        0x01c132f8:"080940f9", # ldr x8,[x8,#16]
        0x01c132fc:"00013fd6", # blr x8
        0x01c13310:"f50300aa", # mov x21,x0 (return)
        0x01c13510:"e403142a", # mov w4,w20 (index)
        0x01c1351c:"60220091", # add x0,x19,#8
        0x01c13534:"e85700a9", # stp x8,x21,[sp]
    }
    assert all(core_by_va[va]["raw"]==word for va,word in exact_dispatch.items())
    dispatch_targets=[]
    for domain,(table,getter,literal) in domains.items():
        assert relative(table+16)==getter-BASE
        dispatch_targets.append({"domain":domain,"stored_table":hex(table),"slot":16,
            "slot_va":hex(table+16),"target":hex(getter),"literal_va":hex(literal)})
    # Verify no explicit redefinition of the saved source or owner in each
    # straight-line construction interval, and decode exact BL targets.
    call_targets={}
    for row in joined:
        assert row["linear_register_preserved"] and not row["interval_branches"],row
        for site in row["interval_calls"]:
            pc=int(site["va"],16)
            word=struct.unpack("<I",raw(pc-BASE,4))[0]
            assert word&0xfc000000==0x94000000,(site,hex(word))
            imm=word&0x3ffffff
            if imm&(1<<25):imm-=1<<26
            dest=pc+4*imm
            call_targets.setdefault(dest,[]).append({"group":row["group"],"domain":row["domain"],"index":row["index"],"va":site["va"]})
    assert sum(map(len,call_targets.values()))==28
    callees=[{"target":hex(va),"sites":sites,"entry_window":window(va,va+0x100)} for va,sites in sorted(call_targets.items())]
    dispatch_proof={"receiver_saved_at":hex(0x01c1328c),"vptr_load_at":hex(0x01c132f0),
        "slot_load_at":hex(0x01c132f8),"indirect_call_at":hex(0x01c132fc),"slot":16,
        "return_capture_at":hex(0x01c13310),"index_pass_at":hex(0x01c13510),
        "result_pair_at":hex(0x01c13534),"instruction_checks":len(exact_dispatch),
        "targets":dispatch_targets,"member_intervals":len(joined),
        "callee_saved_abi_required":True,"callee_preservation_verified":False,
        "enclosing_object_identity_verified":False}
    print("REMAKE_VIRTUAL_GETTER_PROOF",json.dumps(dispatch_proof))
    print("REMAKE_CONSTRUCTION_CALLEES",json.dumps(callees))
    # Resolve the actual imported symbol via original NSO dynamic tables.
    def cstring(va,limit):
        for seg,b in mapped:
            if seg<=va<seg+len(b):
                off=va-seg;end=b.find(b"\0",off,min(off+limit,len(b)))
                assert end>=off,(hex(va),limit)
                return b[off:end].decode("utf-8")
        raise ValueError(hex(va))
    assert len(callees)==1 and int(callees[0]["target"],16)==0x04004450
    plt=0x04004450-BASE
    words=struct.unpack("<IIII",raw(plt,16))
    assert words==(0x90005ef0,0xf944f211,0x91278210,0xd61f0220)
    got=adrp_target(words[0],plt)+((words[1]>>10)&4095)*8
    assert add_imm(words[2])=={"rd":16,"rn":16,"imm":0x9e0}
    relocation=rel[got]
    assert relocation["table"]=="JMPREL" and relocation["type"]==1026 and relocation["symbol"]>0
    dynsym=tags[6][0];dynstr=tags[5][0];strsz=tags[10][0]
    assert tags.get(11,[24])[0]==24
    name_off,info,other,section,value,size=struct.unpack("<IBBHQQ",raw(dynsym+24*relocation["symbol"],24))
    assert name_off<strsz
    symbol=cstring(dynstr+name_off,strsz-name_off)
    plt_proof={"plt":hx(plt),"got":hx(got),"relocation":relocation,"symbol":symbol,
        "symbol_info":info,"symbol_other":other,"symbol_section":section,"symbol_value":hex(value),
        "symbol_size":size,"call_count":28,"import_abi_assumed":True,"implementation_verified":False}
    print("REMAKE_CONSTRUCTION_IMPORT",json.dumps(plt_proof))
    # Recover the exact original format bytes and the actual argument-producing
    # instructions in both branches, including the special representative path.
    def literal_pair(adrp_va,add_va):
        w,q=(struct.unpack("<I",raw(v-BASE,4))[0] for v in (adrp_va,add_va))
        add=add_imm(q);assert add and add["rd"]==add["rn"]==1 and w&31==1
        va=adrp_target(w,adrp_va-BASE)+add["imm"]
        return {"adrp":hex(adrp_va),"add":hex(add_va),"literal_va":hx(va),"literal":cstring(va,256)}
    formats=[literal_pair(0x01c134e8,0x01c134ec),literal_pair(0x01c134fc,0x01c13500)]
    assert formats[0]["literal_va"]==formats[1]["literal_va"]
    def bl_target(va):
        w=struct.unpack("<I",raw(va-BASE,4))[0];assert w&0xfc000000==0x94000000
        imm=w&0x3ffffff
        if imm&(1<<25):imm-=1<<26
        return va+imm*4
    formatter=bl_target(0x01c13514);lookup=bl_target(0x01c13538)
    format_proof={"formats":formats,"formatter":hex(formatter),"lookup":hex(lookup),
        "formatter_window":window(formatter,formatter+0x180),"lookup_window":window(lookup,lookup+0x180),
        "ordinary_arguments":window(0x01c134fc,0x01c13518),
        "special_arguments":window(0x01c134cc,0x01c134fc),
        "special_kind_compare":window(0x01c134a4,0x01c134cc),
        "lookup_arguments":window(0x01c13518,0x01c1353c),
        "key_formula_verified":False,"runtime_verified":False}
    print("REMAKE_FORMAT_PROOF",json.dumps(format_proof))
    # Check the original variadic formatter's internal PLT target, and isolate
    # the ID conversion helpers used by the special representative path.
    def import_at(va):
        pc=va-BASE
        w=struct.unpack("<IIII",raw(pc,16))
        page=adrp_target(w[0],pc);assert page is not None and w[0]&31==16
        assert w[1]&0xffc00000==0xf9400000 and (w[1]>>5)&31==16 and w[1]&31==17
        slot=page+((w[1]>>10)&4095)*8
        add=add_imm(w[2]);assert add=={"rd":16,"rn":16,"imm":slot-page} and w[3]==0xd61f0220
        r=rel[slot];assert r["table"]=="JMPREL" and r["type"]==1026 and r["symbol"]>0
        off,info,other,shndx,value,size=struct.unpack("<IBBHQQ",raw(dynsym+24*r["symbol"],24))
        assert off<strsz
        return {"plt":hex(va),"got":hx(slot),"relocation":r,"symbol":cstring(dynstr+off,strsz-off),"section":shndx}
    assert formats[0]["literal"]==formats[1]["literal"]=="%s_%05d_%d"
    formatter_import=import_at(bl_target(0x038d12f4))
    assert formatter_import["symbol"]=="_ZN2nn4util9VSNPrintfEPcmPKcSt9__va_list",formatter_import
    formatter_import["demangled_identity"]="nn::util::VSNPrintf"
    formatter_import["implementation_verified"]=False
    assert formatter_import["relocation"]["symbol"]==496 and formatter_import["section"]==0
    print("REMAKE_FORMATTER_IMPORT",json.dumps(formatter_import))
    assert struct.unpack("<I",raw(0x01c13404-BASE,4))[0]==0x52800e88 # mov w8,#0x74
    assert struct.unpack("<I",raw(0x01c134cc-BASE,4))[0]==0x52832348 # mov w8,#0x191a
    assert struct.unpack("<I",raw(0x01c134e4-BASE,4))[0]==0x2a0003e3 # mov w3,w0
    assert struct.unpack("<I",raw(0x01c1350c-BASE,4))[0]==0x2a1603e3 # mov w3,w22
    init_helper=bl_target(0x01c134d8)
    id_helper=bl_target(0x01c134e0)
    assert id_helper==bl_target(0x01c1329c)==bl_target(0x01c132b4)==bl_target(0x01c1332c)==bl_target(0x01c13378)
    helpers={"formatter_import":formatter_import,"representative_raw_id":0x191a,"special_kind":0x74,
        "init_helper":hex(init_helper),"id_helper":hex(id_helper),
        "init_window":window(init_helper,init_helper+0x100),"id_window":window(id_helper,id_helper+0x100),
        "kind_resolution_window":window(0x01c1340c,0x01c134a8),
        "ordinary_id_source":window(0x01c1328c,0x01c132a8),
        "id_helper_shared_by_paths":True,"id_helper_semantics_verified":False,
        "kind_prefix_semantics_verified":False,"runtime_verified":False}
    print("REMAKE_KEY_HELPERS",json.dumps(helpers))
    # Keep the exact first return-delimited instruction sequence for inspection;
    # this is not a function boundary claim when an earlier conditional return exists.
    def helper_probe(va):
        rows=window(va,va+0x100)
        ret=next((n for n,r in enumerate(rows) if r["op"].strip()=="ret"),None)
        prefix=rows if ret is None else rows[:ret+1]
        return {"entry":hex(va),"first_return":None if ret is None else prefix[-1]["va"],
            "prefix":prefix,"direct_calls":[{"site":r["va"],"target":hex(bl_target(int(r["va"],16)))} for r in prefix if r["op"].startswith("bl ")]}
    helper_probes={"init":helper_probe(init_helper),"id":helper_probe(id_helper),
        "kind":helper_probe(bl_target(0x01c133d8))}
    print("REMAKE_KEY_HELPER_PREFIXES",json.dumps(helper_probes))
    # The first RET was not the full helper boundary. Capture the alternate
    # flag=3 branch and complete representative initializer, including writes.
    id_rows=window(id_helper,id_helper+0x160)
    init_rows=window(init_helper,init_helper+0x218)
    kind_entry=bl_target(0x01c133d8)
    kind_rows=window(kind_entry,kind_entry+0x258)
    id_by_va={int(r["va"],16):r for r in id_rows}
    checks={0x0277d6d4:"00004079",0x0277d6d8:"29d48252",
        0x0277d6e4:"09208652",0x0277d6f8:"080d4039",0x0277d6fc:"09050072",
        0x0277d700:"c0020054",0x0277d71c:"08150253",0x0277d74c:"20d968b8",
        0x0277d754:"00308252",0x0277d760:"c0035fd6"}
    assert all(id_by_va[va]["raw"]==word for va,word in checks.items())
    # Decode the conditional zero branch destination, not just its mnemonic.
    w=int.from_bytes(bytes.fromhex(id_by_va[0x0277d700]["raw"]),"little")
    imm=(w>>5)&0x7ffff
    if imm&(1<<18):imm-=1<<19
    assert 0x0277d700+imm*4==0x0277d758
    # The table is indexed with values constrained to [0,16].
    adrp,addword=struct.unpack("<II",raw(0x0277d738-BASE,8))
    add=add_imm(addword);assert add and add["rd"]==add["rn"]==9
    id_table=adrp_target(adrp,0x0277d738-BASE)+add["imm"]
    table_values=list(struct.unpack("<17I",raw(id_table,17*4)))
    normal_cases=[]
    for ident in (6426,0x16a1,0x3100,0x1180,0,65535):
        # This model covers only the byte-3 low-two-bit zero branch.
        for flags in (0,4,0xfc):
            normal_cases.append({"raw_id":ident,"byte3":flags,"resolved_id":ident,
                "path":"special_id" if ident in (0x16a1,0x3100) else "low_two_bits_zero"})
    # Inspect writes through the initializer's observed receiver register X19.
    # Aliased writes and called functions are retained in full windows, not
    # assumed absent merely because there are no explicit direct stores.
    receiver_writes=[]
    for r in init_rows:
        i=decode_at(int(r["va"],16));o=i.operands
        if i.mnemonic.startswith(("st","str")) and o and o[-1].type==ARM64_OP_MEM and i.reg_name(o[-1].mem.base)=="x19":
            receiver_writes.append(r)
    id_proof={"instruction_checks":len(checks),"zero_flag_return_path_verified":True,
        "zero_flag_cases":normal_cases,"conversion_table_va":hx(id_table),
        "conversion_table_values":table_values,"id_helper_extended_window":id_rows,
        "initializer_extended_window":init_rows,"initializer_receiver_store_candidates":receiver_writes,
        "kind_helper_extended_window":kind_rows,"representative_post_init_flags_verified":False,
        "kind_prefix_verified":False,"runtime_verified":False}
    print("REMAKE_ID_PATH_PROOF",json.dumps(id_proof))
    # Pin the exact observed flag normalization, then examine the final
    # initializer helper before asserting the representative's post-init ID.
    assert table_values==list(range(7699,7715))+[13793]
    init_by_va={int(r["va"],16):r for r in init_rows}
    norm_checks={0x0277d698:"680e4039",0x0277d69c:"08011912",
        0x0277d6a0:"680e0039",0x0277d6a4:"e00313aa",
        0x0277d6a8:"e8060094",0x0277d6c0:"c0035fd6"}
    assert all(init_by_va[va]["raw"]==word for va,word in norm_checks.items())
    assert {int(r["va"],16) for r in receiver_writes}=={0x0277d64c,0x0277d6a0}
    final_init=bl_target(0x0277d6a8);assert final_init==0x0277f248
    # Follow the known alternate ID branch without conflating the next function.
    secondary_adrp,secondary_add=struct.unpack("<II",raw(0x0277d77c-BASE,8))
    a2=add_imm(secondary_add);assert a2 and a2["rd"]==a2["rn"]==9
    secondary_table=adrp_target(secondary_adrp,0x0277d77c-BASE)+a2["imm"]
    secondary_values=list(struct.unpack("<4I",raw(secondary_table,16)))
    # The kind-name resolver uses the same field hash as the archived ItemKind
    # schema, but its runtime row mapping and final return still need proof.
    kind_by_va={int(r["va"],16):r for r in kind_rows}
    assert kind_by_va[0x01ae1ff4]["raw"]=="111d8052"
    assert kind_by_va[0x01ae1ff8]["raw"]=="f1f7b072"
    assert kind_by_va[0x01ae2084]["raw"]=="3f00116b"
    _,kc,ks,_=__import__("acnh303_item_resource_v12",fromlist=["table"]).table(a.upstream,"ItemKind")
    from acnh303_item_resource_v12 import field,text
    assert len(ks)==189
    kind_name=text(field(ks[0x74],kc,"87BF00E8"))
    assert kind_name=="Bromide"
    final_rows=window(final_init,final_init+0x300)
    final_calls=[{"site":r["va"],"target":hex(bl_target(int(r["va"],16)))} for r in final_rows if r["op"].startswith("bl ")]
    final_stores=[r for r in final_rows if r["op"].startswith(("str","stur","stp","stb","sth"))]
    flag_proof={"normalization_instruction_checks":len(norm_checks),
        "normalization_mask":128,"all_input_byte_values_checked":256,
        "normalized_low_two_bits_zero":all((v&128)&3==0 for v in range(256)),
        "direct_initializer_writes":receiver_writes,
        "final_helper":hex(final_init),"final_helper_window":final_rows,
        "final_helper_calls":final_calls,"final_helper_store_candidates":final_stores,
        "secondary_id_table_va":hx(secondary_table),"secondary_id_table_values":secondary_values,
        "alternate_id_helper":helper_probe(bl_target(0x0277d768)),
        "kind_field_hash":"87BF00E8","original_kind_row_count":len(ks),
        "original_kind_index":0x74,"original_kind_field_text":kind_name,
        "kind_return_window":window(0x01ae2148,0x01ae2180),
        "representative_post_init_flags_verified":False,"runtime_kind_row_mapping_verified":False,
        "promotion_authorized":False}
    print("REMAKE_REPRESENTATIVE_FLAG_PROOF",json.dumps(flag_proof))
    # Cross-check original ItemParam kind CRC against every original ItemKind
    # row. Distinguish physical BCSV row position from native runtime indexing.
    import zlib
    from acnh303_item_resource_v12 import table
    kind_raw,kcols,krows,_=table(a.upstream,"ItemKind")
    item_raw,icols,irows,_=table(a.upstream,"ItemParam")
    assert sha(item_raw)=="9f31230158ab9ace881fe6e5c64579e206f5318646d8d77d8ac7c197abed3609"
    assert len(irows)==11178 and len(krows)==189
    kind_crc=zlib.crc32(kind_name.encode("utf8"))
    same_crc=[{"physical_row":n,"name":text(field(b,kcols,"87BF00E8"))}
        for n,b in enumerate(krows) if zlib.crc32(text(field(b,kcols,"87BF00E8")).encode("utf8"))==kind_crc]
    assert same_crc==[{"physical_row":116,"name":"Bromide"}],same_crc
    photo_ids=sorted(int.from_bytes(field(b,icols,"54706054"),"little") for b in irows
        if int.from_bytes(field(b,icols,"5270EB75"),"little")==kind_crc)
    assert len(photo_ids)==len(set(photo_ids))==479 and 6426 in photo_ids
    assert all(0<=i<=65535 for i in photo_ids)
    photo_kind_proof={"item_kind_sha256":sha(kind_raw),"item_param_sha256":sha(item_raw),
        "item_count":len(irows),"kind_count":len(krows),"kind_crc32":f"{kind_crc:08X}",
        "kind_hash_matches":same_crc,"photo_item_ids":photo_ids,"photo_item_count":len(photo_ids),
        "representative_item_id":6426,"other_photo_count":len(photo_ids)-1,
        "ordinary_zero_flag_id_cases":len(photo_ids),
        "native_row_mapping_verified":False,"promotion_authorized":False}
    print("REMAKE_PHOTO_KIND_PROOF",json.dumps(photo_kind_proof))
    # Conservative intraprocedural reachability: follow both sides of every
    # conditional branch, fall through calls, stop at returns/indirect exits.
    # Do not treat the arbitrary exploration bound as a function boundary.
    from capstone.arm64_const import ARM64_OP_IMM
    def reachable(entry,limit):
        pending=[entry];visited={};edges=[];exits=[];calls=[]
        while pending:
            va=pending.pop()
            if va in visited:continue
            if not entry<=va<limit or va%4:
                exits.append({"target":hex(va),"reason":"outside_probe_bound"});continue
            ins=decode_at(va);m=ins.mnemonic
            visited[va]={"va":hx(va-BASE),"raw":bytes(ins.bytes).hex(),"op":m+" "+ins.op_str}
            if m in ("ret","eret","br","brk","udf"):
                exits.append({"site":hex(va),"reason":m});continue
            targets=[va+4]
            if m=="bl":
                calls.append({"site":hex(va),"target":hex(bl_target(va))})
            elif m=="blr":
                calls.append({"site":hex(va),"target":None})
            elif m=="b" or m.startswith(("b.","cb","tb")):
                op=ins.operands[-1];assert op.type==ARM64_OP_IMM,(hex(va),m)
                dest=op.imm+BASE
                targets=[dest] if m=="b" else [dest,va+4]
            for target in targets:
                edges.append([hex(va),hex(target)])
                if target not in visited:pending.append(target)
        return {"entry":hex(entry),"limit":hex(limit),"instructions":[visited[x] for x in sorted(visited)],
            "edges":edges,"exits":exits,"calls":calls}
    cfg=reachable(final_init,final_init+0x1000)
    direct_receiver_stores=[]
    for r in cfg["instructions"]:
        i=decode_at(int(r["va"],16));ops=i.operands
        if i.mnemonic.startswith(("str","stur","stp")) and ops and ops[-1].type==ARM64_OP_MEM:
            mem=ops[-1].mem
            if i.reg_name(mem.base)=="x19":direct_receiver_stores.append(r|{"offset":mem.disp,"indexed":bool(mem.index)})
    final_cfg_proof={"reachable_instruction_count":len(cfg["instructions"]),"edges":len(cfg["edges"]),
        "exits":cfg["exits"],"calls":cfg["calls"],"direct_x19_store_candidates":direct_receiver_stores,
        "all_path_receiver_alias_proven":False,"representative_path_proven":False,
        "cfg":cfg}
    print("REMAKE_FINAL_INIT_CFG",json.dumps({k:v for k,v in final_cfg_proof.items() if k!="cfg"}))
    # Forward, path-merged register-origin analysis. Unknown loads, unmodeled
    # instructions and external calls remain unknown; this is NOT an alias proof.
    # AAPCS64 preservation is assumed only for x19-x29 and SP at calls.
    from collections import deque
    registers=["x"+str(n) for n in range(31)]+["sp"]
    def norm(n):
        return {"fp":"x29","lr":"x30","wsp":"sp"}.get(n,canonical(n))
    def origins_for(graph):
        entry=int(graph["entry"],16)
        successors=defaultdict(list)
        for a1,b1 in graph["edges"]:successors[int(a1,16)].append(int(b1,16))
        instructions={int(r["va"],16):r for r in graph["instructions"]}
        initial={r:frozenset({"unknown"}) for r in registers}
        initial["x0"]=frozenset({"receiver"});initial["sp"]=frozenset({"stack"})
        states={entry:initial};pending=deque([entry])
        while pending:
            va=pending.popleft();before=states[va];after=dict(before)
            i=decode_at(va);o=i.operands;m=i.mnemonic
            def rn(op):return norm(i.reg_name(op.reg)) if op.type==ARM64_OP_REG else None
            for r in i.regs_access()[1]:
                n=i.reg_name(r);key=norm(n)
                if key in after:after[key]=frozenset({"scalar" if n.startswith("w") and n!="wsp" else "unknown"})
            if m=="mov" and len(o)==2 and rn(o[0]) in after:
                key=rn(o[0])
                if i.reg_name(o[0].reg).startswith("x") or i.reg_name(o[0].reg) in ("fp","lr","sp"):
                    if o[1].type==ARM64_OP_REG:
                        after[key]=before.get(rn(o[1]),frozenset({"unknown"}))
                    elif o[1].type==ARM64_OP_IMM:after[key]=frozenset({"scalar"})
            elif m in ("add","sub") and len(o)==3 and rn(o[0]) in after and rn(o[1]) in before and o[2].type==ARM64_OP_IMM:
                key=rn(o[0])
                if i.reg_name(o[0].reg).startswith("x") or i.reg_name(o[0].reg) in ("fp","lr","sp"):
                    after[key]=before[rn(o[1])]
            elif m in ("adr","adrp") and o and rn(o[0]) in after:
                after[rn(o[0])]=frozenset({"static_address"})
            # Writeback on SP changes its offset, not its origin.
            if i.writeback and any(op.type==ARM64_OP_MEM and norm(i.reg_name(op.mem.base))=="sp" for op in o):
                after["sp"]=before["sp"]
            if m in ("bl","blr"):
                for r in registers[:19]+["x30"]:after[r]=frozenset({"unknown"})
            for nxt in successors[va]:
                if nxt not in instructions:continue
                old=states.get(nxt)
                merged=after if old is None else {r:old[r]|after[r] for r in registers}
                if old!=merged:states[nxt]=merged;pending.append(nxt)
        return states
    def inspect_origins(graph):
        states=origins_for(graph);writes=[];call_args=[]
        for r in graph["instructions"]:
            va=int(r["va"],16);i=decode_at(va);o=i.operands
            st=states[va]
            if i.mnemonic.startswith(("str","stur","stp","stnp","stxr","stlxr","stlr")):
                for op in o:
                    if op.type!=ARM64_OP_MEM:continue
                    base=norm(i.reg_name(op.mem.base))
                    writes.append(r|{"base":base,"base_origins":sorted(st.get(base,{"unknown"})),
                        "offset":op.mem.disp,"indexed":bool(op.mem.index)})
            if i.mnemonic in ("bl","blr"):
                call_args.append({"site":r["va"],"target":hex(bl_target(va)) if i.mnemonic=="bl" else None,
                    "arguments":{k:sorted(st[k]) for k in registers[:8]},
                    "x19_origins":sorted(st["x19"]),"window":window(max(int(graph["entry"],16),va-24),va+4)})
        return {"store_candidates":writes,"call_arguments":call_args,
            "receiver_or_unknown_store_candidates":[r for r in writes if "receiver" in r["base_origins"] or "unknown" in r["base_origins"]],
            "all_pointer_aliases_proven":False,"interprocedural_effects_verified":False}
    init_cfg=reachable(init_helper,id_helper)
    id_cfg=reachable(id_helper,0x0277d7b4)
    final_origins=inspect_origins(cfg)
    initial_origins=inspect_origins(init_cfg)
    id_origins=inspect_origins(id_cfg)
    assert len(final_origins["call_arguments"])==25
    assert len(final_origins["receiver_or_unknown_store_candidates"])>=6
    origin_report={"method":"conservative_register_origin_sets","abi_assumed":True,
        "initial_initializer":initial_origins,"final_initializer":final_origins,
        "id_helper":id_origins,"init_cfg":init_cfg,"id_cfg":id_cfg,
        "representative_state_verified":False}
    print("REMAKE_RECEIVER_ORIGINS",json.dumps({k:{"stores":v["receiver_or_unknown_store_candidates"],
        "calls":[{a:b for a,b in r.items() if a!="window"} for r in v["call_arguments"]]}
        for k,v in (("initial",initial_origins),("final",final_origins),("id",id_origins))}))
    # Pin the observed frame-pointer setup independently from Capstone's fp/x29
    # spelling. This regression must catch the previous unknown origin.
    fp_setup={0x0277d4c0:"fd830091",0x0277f260:"fd830091",0x0277d6cc:"fd030091"}
    for va,encoding in fp_setup.items():assert raw(va-BASE,4).hex()==encoding
    frame_origins={}
    for name,graph,origins in (("initial",init_cfg,initial_origins),("final",cfg,final_origins),("id",id_cfg,id_origins)):
        stores_for_frame=[r for r in origins["store_candidates"] if r["base"]=="x29"]
        assert stores_for_frame and all(r["base_origins"]==["stack"] for r in stores_for_frame),(name,stores_for_frame)
        frame_origins[name]={"frame_stores":len(stores_for_frame),
            "receiver_or_unknown_stores":origins["receiver_or_unknown_store_candidates"]}
    from collections import Counter
    x0_counts=Counter(",".join(r["arguments"]["x0"]) for r in final_origins["call_arguments"])
    assert x0_counts=={"receiver":4,"stack":21},x0_counts
    original_calls=[r for r in final_origins["call_arguments"] if r["arguments"]["x0"]==["receiver"]]
    assert all(int(r["target"],16)==id_helper for r in original_calls)
    assert not id_origins["receiver_or_unknown_store_candidates"]
    # Exact zero-flag ID path: verify the representative's initial stack word,
    # then recover the taken branch and epilogue from the original instructions.
    representative_init={0x01c134cc:"48238352",0x01c134d0:"e0030091",0x01c134d4:"e80300f9"}
    for va,encoding in representative_init.items():assert raw(va-BASE,4).hex()==encoding
    direct_id_path=[0x0277d6d0,0x0277d6d4,0x0277d6d8,0x0277d6dc,0x0277d6e0,
        0x0277d6e4,0x0277d6e8,0x0277d6ec,0x0277d6f8,0x0277d6fc,0x0277d700,
        0x0277d758,0x0277d75c,0x0277d760]
    id_edges={tuple(int(x,16) for x in e) for e in id_cfg["edges"]}
    assert all((a,b) in id_edges for a,b in zip(direct_id_path,direct_id_path[1:]))
    assert all(not decode_at(va).mnemonic.startswith(("str","stp","stur","bl")) for va in direct_id_path)
    representative_proof={"frame_origin_regression":frame_origins,"final_x0_origin_counts":dict(x0_counts),
        "original_receiver_calls":[{k:v for k,v in r.items() if k!="window"} for r in original_calls],
        "id_helper_direct_receiver_or_unknown_store_count":len(id_origins["receiver_or_unknown_store_candidates"]),
        "representative_initial_bytes":struct.pack("<Q",6426).hex(),
        "representative_zero_flag_id_path":[{"va":hex(va),"raw":raw(va-BASE,4).hex()} for va in direct_id_path],
        "zero_flag_expected_id":6426,"final_initializer_post_state_verified":False,
        "other_argument_aliases_verified":False,"promotion_authorized":False}
    print("REMAKE_FRAME_ORIGIN_PROOF",json.dumps(representative_proof))
    # Execute the actual NSO instruction bytes in a bounded ARM64 emulator.
    # No OS or game services are stubbed. Only self-contained paths are tested.
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE
    from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X19, UC_ARM64_REG_X29, UC_ARM64_REG_X30, UC_ARM64_REG_SP, UC_ARM64_REG_PC
    import unicorn
    emu=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    page_size=4096
    mapped_pages=set()
    def map_original(va,length):
        for page in range(va&~4095,(va+length+4095)&~4095,4096):
            if page in mapped_pages:continue
            emu.mem_map(page,page_size,UC_PROT_READ|UC_PROT_EXEC)
            emu.mem_write(page,raw(page-BASE,page_size))
            mapped_pages.add(page)
    map_original(id_helper,0x100)
    map_original(id_table+BASE,68)
    for name,(table_va,getter,literal) in domains.items():
        map_original(getter,12)
        map_original(literal,len("STR_Remake_"+name)+1)
    stop=0x70000000;item=0x71000000;stack=0x72000000
    emu.mem_map(stop,page_size,UC_PROT_READ|UC_PROT_EXEC)
    emu.mem_map(item,page_size,UC_PROT_READ|UC_PROT_WRITE)
    emu.mem_map(stack,0x4000,UC_PROT_READ|UC_PROT_WRITE)
    sp=stack+0x3000
    def execute(entry,arg,budget=128):
        emu.reg_write(UC_ARM64_REG_X0,arg)
        emu.reg_write(UC_ARM64_REG_X19,0x1919191919191919)
        emu.reg_write(UC_ARM64_REG_X29,0x2929292929292929)
        emu.reg_write(UC_ARM64_REG_X30,stop)
        emu.reg_write(UC_ARM64_REG_SP,sp)
        emu.emu_start(entry,stop,count=budget)
        assert emu.reg_read(UC_ARM64_REG_PC)==stop,(hex(entry),"did not return",hex(emu.reg_read(UC_ARM64_REG_PC)),budget)
        assert emu.reg_read(UC_ARM64_REG_SP)==sp
        assert emu.reg_read(UC_ARM64_REG_X19)==0x1919191919191919
        assert emu.reg_read(UC_ARM64_REG_X29)==0x2929292929292929
        return emu.reg_read(UC_ARM64_REG_X0)
    def test_id(ident,flag,expected):
        payload=struct.pack("<HBBI",ident,0x5a,flag,0x12345678)
        emu.mem_protect(item,page_size,UC_PROT_READ|UC_PROT_WRITE)
        emu.mem_write(item,payload)
        emu.mem_protect(item,page_size,UC_PROT_READ)
        actual=execute(id_helper,item)
        assert actual==expected,(ident,flag,expected,actual)
        assert bytes(emu.mem_read(item,8))==payload
    cases=0
    assert not {0x16a1,0x3100}&set(photo_ids)
    for ident in photo_ids:
        for flag in range(0,256,4):
            test_id(ident,flag,ident)
            cases+=1
    assert cases==479*64
    extra_cases=0
    for high in (0,0x40,0x80,0xc0):
        for idx in range(16):
            test_id(6426,high|(idx<<2)|1,table_values[idx]);extra_cases+=1
            test_id(6426,high|(idx<<2)|2,0x1180);extra_cases+=1
        test_id(6426,high|0x3f,table_values[16]);extra_cases+=1
    for ident in (0x16a1,0x3100):
        for flag in range(256):
            test_id(ident,flag,ident);extra_cases+=1
    getter_results=[]
    for name,(table_va,getter,literal) in domains.items():
        result=execute(getter,item)
        assert result==literal
        token=bytes(emu.mem_read(result,len("STR_Remake_"+name)+1))
        assert token==("STR_Remake_"+name).encode()+b"\0"
        getter_results.append({"domain":name,"getter":hex(getter),"returned_pointer":hex(result),"literal":token[:-1].decode()})
    emulator_proof={"emulator":"Unicorn","version":unicorn.__version__,
        "original_instruction_bytes":True,"photo_zero_flag_cases_passed":cases,
        "other_id_cases_passed":extra_cases,"getter_cases_passed":len(getter_results),
        "getter_results":getter_results,"receiver_memory_read_only":True,
        "return_and_saved_registers_checked":True,"full_game_runtime_verified":False,
        "representative_full_initializer_emulated":False,"promotion_authorized":False}
    print("REMAKE_NATIVE_EMULATOR_PROOF",json.dumps(emulator_proof))
    # Recover the real BCSV row geometry and execute the native row-index
    # arithmetic against the original table bytes. If a row backreference
    # must be synthesized, only use unused leading bytes, never field data.
    from unicorn.arm64_const import UC_ARM64_REG_X9
    map_original(0x01ae1ef8,0x58)
    def row_geometry_probe(table_name,base_addr,raw_table,cols,rows,first_row,selected):
        count,stride,fields=struct.unpack_from("<IIH",raw_table)
        header_size=28 if raw_table[10] else 12
        assert count==len(rows) and first_row==header_size+8*fields
        assert all(len(r)==stride for r in rows)
        first_field_offset=min(off for off,size in cols.values())
        entries=[];native_count=0;adapted_count=0;blocked_count=0
        region_size=(len(raw_table)+4095)&~4095
        emu.mem_map(base_addr,region_size,UC_PROT_READ|UC_PROT_WRITE)
        emu.mem_write(base_addr,raw_table)
        for idx in selected:
            row_offset=first_row+idx*stride
            row_addr=base_addr+row_offset
            row=rows[idx]
            raw_backref=struct.unpack_from("<I",row)[0]
            if raw_backref==row_offset:
                mode="original_backreference";native_count+=1
            elif first_field_offset>=4:
                mode="synthetic_reserved_backreference";adapted_count+=1
                emu.mem_write(row_addr,struct.pack("<I",row_offset))
                for off,size in cols.values():
                    assert bytes(emu.mem_read(row_addr+off,size))==row[off:off+size]
            else:
                blocked_count+=1;mode="no_proven_reserved_backreference"
                entries.append({"row":idx,"offset":row_offset,"first_word":raw_backref,"mode":mode})
                continue
            emu.reg_write(UC_ARM64_REG_X9,row_addr)
            emu.reg_write(UC_ARM64_REG_SP,sp)
            emu.emu_start(0x01ae1ef8,0x01ae1f50,count=64)
            assert emu.reg_read(UC_ARM64_REG_PC)==0x01ae1f50,(table_name,idx)
            assert emu.reg_read(UC_ARM64_REG_X9)==idx,(table_name,idx,emu.reg_read(UC_ARM64_REG_X9))
            entries.append({"row":idx,"offset":row_offset,"first_word":raw_backref,"mode":mode,"native_index_result":idx})
        assert native_count+adapted_count+blocked_count==len(selected)
        return {"table":table_name,"sha256":sha(raw_table),"rows":count,"stride":stride,
            "fields":fields,"header_size":header_size,"first_row_offset":first_row,
            "first_declared_field_offset":first_field_offset,"selected":len(selected),
            "exact_original_rows_passed":native_count,"synthetic_reserved_rows_passed":adapted_count,
            "blocked_rows":blocked_count,"records":entries,
            "runtime_row_table_verified":False}
    _,_,_,kind_first=table(a.upstream,"ItemKind")
    _,_,_,item_first=table(a.upstream,"ItemParam")
    photo_row_indices=[i for i,b in enumerate(irows) if int.from_bytes(field(b,icols,"54706054"),"little") in set(photo_ids)]
    assert len(photo_row_indices)==479
    geometry={"kind":row_geometry_probe("ItemKind",0x74000000,kind_raw,kcols,krows,kind_first,list(range(189))),
        "item":row_geometry_probe("ItemParam",0x75000000,item_raw,icols,irows,item_first,photo_row_indices),
        "native_arithmetic_only":True,"production_row_loader_verified":False,"promotion_authorized":False}
    print("REMAKE_BCSV_ROW_GEOMETRY",json.dumps({k:({a:b for a,b in v.items() if a!="records"} if isinstance(v,dict) else v) for k,v in geometry.items()}))
    # Test the original indexed-u16 reader using a CRC-derived synthetic
    # table. Physical row order is not asserted to be the live loader order.
    from unicorn.arm64_const import UC_ARM64_REG_X10, UC_ARM64_REG_X11, UC_ARM64_REG_X17, UC_ARM64_REG_X18
    crc_rows=defaultdict(list)
    for idx,row in enumerate(krows):
        label=text(field(row,kcols,"87BF00E8"))
        crc_rows[zlib.crc32(label.encode("utf8"))].append(idx)
    candidate_indices=[]
    unresolved_rows=[]
    for idx,row in enumerate(irows):
        h=int.from_bytes(field(row,icols,"5270EB75"),"little")
        matches=crc_rows.get(h,[])
        if len(matches)==1:candidate_indices.append(matches[0])
        else:
            candidate_indices.append(0xffff)
            unresolved_rows.append({"row":idx,"crc32":f"{h:08X}","matches":matches})
    assert all(candidate_indices[idx]==116 for idx in photo_row_indices)
    mapping_base=0x76000000
    emu.mem_map(mapping_base,0x10000,UC_PROT_READ|UC_PROT_WRITE)
    mapping_rows=mapping_base+0x100
    emu.mem_write(mapping_base,struct.pack("<IIQ",len(irows),0,mapping_rows))
    expected_mapping_bytes=struct.pack("<"+"H"*len(candidate_indices),*candidate_indices)
    mapping_input_proof={"source":"independent_crc_fixture","native_artifact_verified":False}
    if a.native_mapping:
        native_bytes=a.native_mapping.read_bytes()
        assert sha(native_bytes)=="96d5de5d553400564a2f15a6db6b47c17797edaa95d0e1985b6349086e74272a"
        assert native_bytes==expected_mapping_bytes
        mapping_input_proof={"source":"pinned_native_english_mapping_artifact","source_run":46828338837,
            "native_artifact_verified":True,"rows":len(candidate_indices),"sha256":sha(native_bytes),
            "independent_crc_comparison":True,"production_loader_verified":False}
        expected_mapping_bytes=native_bytes
    emu.mem_write(mapping_rows,expected_mapping_bytes)
    print("REMAKE_MAPPING_INPUT_PROOF",json.dumps(mapping_input_proof),flush=True)
    aw,lw=struct.unpack("<II",raw(0x01ae1f50-BASE,8))
    mapping_got=BASE+adrp_target(aw,0x01ae1f50-BASE)+((lw>>10)&4095)*8
    assert lw&0xffc00000==0xf9400000
    map_original(mapping_got,8)
    emu.mem_write(mapping_got,struct.pack("<Q",mapping_base))
    map_original(0x01ae1f4c,0x3c)
    mapping_cases=[]
    for idx in photo_row_indices+[len(irows),len(irows)+1]:
        emu.reg_write(UC_ARM64_REG_X9,idx)
        emu.reg_write(UC_ARM64_REG_X10,len(irows))
        emu.emu_start(0x01ae1f4c,0x01ae1f88,count=32)
        assert emu.reg_read(UC_ARM64_REG_PC)==0x01ae1f88
        actual=emu.reg_read(UC_ARM64_REG_X9)
        expected=116 if idx<len(irows) else 0
        assert actual==expected,(idx,actual,expected)
        mapping_cases.append({"row":idx,"result":actual})
    # Execute the native descriptor scan against unchanged original BCSV
    # header bytes. The cache is synthetic; the hash and offset are not.
    header_size=28 if kind_raw[10]==1 else 12
    cache=mapping_base+0x8000
    descriptor_base=0x74000000+header_size
    field_count=struct.unpack_from("<H",kind_raw,8)[0]
    field_offset,field_span=kcols["87BF00E8"]
    # 2078 increments X0 by four, and 2080 reads [X0-4].
    # Enter before that ADD with the descriptor start, then verify both
    # instructions and the exact descriptor walk in CI.
    assert raw(0x01ae2078-BASE,4).hex()=="00100091"
    assert raw(0x01ae2080-BASE,4).hex()=="01c05fb8"
    emu.reg_write(UC_ARM64_REG_X0,descriptor_base)
    emu.reg_write(UC_ARM64_REG_X11,cache)
    emu.reg_write(UC_ARM64_REG_X17,0x87bf00e8)
    emu.reg_write(UC_ARM64_REG_X18,field_count)
    map_original(0x01ae2078,0x34)
    emu.emu_start(0x01ae2078,0x01ae20ac,count=field_count*6+32)
    assert emu.reg_read(UC_ARM64_REG_PC)==0x01ae20ac
    actual_offset=struct.unpack("<I",bytes(emu.mem_read(cache+0x70,4)))[0]
    assert actual_offset==field_offset,(actual_offset,field_offset)
    original_prefix=bytes(emu.mem_read(0x74000000+kind_first+116*len(krows[116])+actual_offset,field_span))
    assert text(original_prefix)=="Bromide"
    runtime_mapping_probe={"mapping_got":hx(mapping_got-BASE),
        "candidate_table_rows":len(candidate_indices),"unresolved_crc_rows":unresolved_rows,
        "photo_mapping_cases_passed":479,"out_of_range_cases_passed":2,
        "mapping_cases":mapping_cases,"synthetic_crc_mapping":not mapping_input_proof["native_artifact_verified"],"mapping_input_proof":mapping_input_proof,
        "descriptor_hash":"87BF00E8","descriptor_offset":actual_offset,
        "descriptor_original_bytes_verified":True,"original_prefix":text(original_prefix),
        "live_loader_mapping_verified":False,"full_kind_resolver_emulated":False,"promotion_authorized":False}
    print("REMAKE_RUNTIME_MAPPING_PROBE",json.dumps({k:v for k,v in runtime_mapping_probe.items() if k not in ("mapping_cases","unresolved_crc_rows")}))


    # Use an explicitly synthetic resource environment, not a claimed game
    # snapshot. First execute the full no-manager path, then the successful
    # manager lookup and flag-normalization prefix up to final_init entry.
    def pointer(addr,value):
        emu.mem_write(addr,struct.pack("<Q",value))
    def u32(addr,value):
        emu.mem_write(addr,struct.pack("<I",value))
    def u16(addr,value):
        emu.mem_write(addr,struct.pack("<H",value))
    def got_at(adrp_va,ldr_va):
        w=struct.unpack("<I",raw(adrp_va-BASE,4))[0]
        q=struct.unpack("<I",raw(ldr_va-BASE,4))[0]
        assert q&0xffc00000==0xf9400000
        return BASE+adrp_target(w,adrp_va-BASE)+((q>>10)&4095)*8
    primary_got=got_at(0x0277d4c4,0x0277d4cc)
    secondary_got=got_at(0x0277d54c,0x0277d554)
    assert primary_got==got_at(0x0277f278,0x0277f280)
    for addr in (primary_got,secondary_got):
        map_original(addr,8)
    # The fallback singleton address is directly materialized by ADRP/ADD.
    w,q=struct.unpack("<II",raw(0x0277f3dc-BASE,8))
    fallback=BASE+adrp_target(w,0x0277f3dc-BASE)+add_imm(q)["imm"]
    assert fallback==0x05150358
    # This writable singleton may be in zero-fill storage, outside the
    # original NSO file-backed ranges. Use a dedicated synthetic data page.
    fallback_page=fallback&~4095
    if fallback_page not in mapped_pages:
        emu.mem_map(fallback_page,page_size,UC_PROT_READ|UC_PROT_WRITE)
        mapped_pages.add(fallback_page)
    fixture=0x73000000
    emu.mem_map(fixture,0x100000,UC_PROT_READ|UC_PROT_WRITE)
    primary_global=fixture
    secondary_global=fixture+8
    pointer(primary_got,primary_global)
    pointer(secondary_got,secondary_global)
    pointer(fallback,0)
    pointer(primary_global,0)
    pointer(secondary_global,0)
    for graph in (init_cfg,cfg,id_cfg):
        for row in graph["instructions"]:map_original(int(row["va"],16),4)
    # Full execution with both resource managers absent. The actual function
    # must return without a call hook and preserve the initial Item bytes.
    emu.mem_protect(item,page_size,UC_PROT_READ|UC_PROT_WRITE)
    payload=struct.pack("<Q",6426)
    emu.mem_write(item,payload)
    execute(init_helper,item)
    assert bytes(emu.mem_read(item,8))==payload
    absent_result=bytes(emu.mem_read(item,8)).hex()
    # Model a primary resource hit and a secondary row miss. The minimal
    # fixture mirrors the exact offsets read by the original instructions.
    manager=fixture+0x1000
    primary_table=fixture+0x60000
    secondary_table=fixture+0x61000
    primary_rows=fixture+0x62000
    secondary_rows=fixture+0x63000
    opaque_row=fixture+0x64000
    pointer(primary_global,manager)
    pointer(manager+0x57e58,primary_table)
    pointer(secondary_global,secondary_table)
    for t,rows in ((primary_table,primary_rows),(secondary_table,secondary_rows)):
        u16(t+0x1f8,6426);u32(t+0x1d8,1);pointer(t+0x1e0,rows)
    pointer(primary_rows,opaque_row)
    pointer(secondary_rows,0)
    # Materialize the original relocated vptr used for the stack Item copy.
    # The stack vptr comes from a direct ADRP/ADD, not the secondary GOT.
    vptr_adrp,vptr_add=struct.unpack("<II",raw(0x0277d50c-BASE,8))
    vptr_info=add_imm(vptr_add);assert vptr_info and vptr_info["rd"]==vptr_info["rn"]==8
    stack_vptr=BASE+adrp_target(vptr_adrp,0x0277d50c-BASE)+vptr_info["imm"]+16
    assert stack_vptr==0x04a36b50
    map_original(stack_vptr,8)
    # No called function is replaced. Stop at the exact final-helper entry;
    # this tests only the original initial normalization path.
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UcError
    from collections import deque
    def execute_prefix(entry,end,arg):
        # Stop via a code hook as well as the requested address. Do not
        # reuse translated blocks compiled for a previous end address.
        trace=deque(maxlen=48);hit=[];fault=[]
        def on_code(uc,addr,size,user):
            trace.append(hex(addr))
            if addr==end:
                hit.append(addr);uc.emu_stop()
        def on_invalid(uc,access,addr,size,value,user):
            fault.append({"access":access,"address":hex(addr),"size":size,
                "pc":hex(uc.reg_read(UC_ARM64_REG_PC)),
                "lr":hex(uc.reg_read(UC_ARM64_REG_X30))})
            return False
        emu.ctl_flush_tb()
        code_hook=emu.hook_add(UC_HOOK_CODE,on_code)
        mem_hook=emu.hook_add(UC_HOOK_MEM_INVALID,on_invalid)
        try:
            emu.reg_write(UC_ARM64_REG_X0,arg)
            emu.reg_write(UC_ARM64_REG_X19,0x1919191919191919)
            emu.reg_write(UC_ARM64_REG_X29,0x2929292929292929)
            emu.reg_write(UC_ARM64_REG_SP,sp)
            emu.reg_write(UC_ARM64_REG_X30,stop)
            emu.emu_start(entry,stop,count=1024)
            assert hit==[end] and emu.reg_read(UC_ARM64_REG_PC)==end
        except (UcError,AssertionError):
            print("REMAKE_INITIALIZER_FAULT",json.dumps({"entry":hex(entry),
                "expected_stop":hex(end),"trace":list(trace),"fault":fault,
                "pc":hex(emu.reg_read(UC_ARM64_REG_PC)),"item":bytes(emu.mem_read(arg,8)).hex()}),flush=True)
            raise
        finally:
            emu.hook_del(code_hook);emu.hook_del(mem_hook)
            emu.ctl_flush_tb()
        return list(trace)
    prefix_cases=[]
    for flag in (0,4,0x80,0xfc):
        original=struct.pack("<HBBI",6426,0x5a,flag,0x12345678)
        emu.mem_write(item,original)
        trace=execute_prefix(init_helper,final_init,item)
        assert emu.reg_read(UC_ARM64_REG_X0)==item
        expected=struct.pack("<HBBI",6426,0x5a,flag&0x80,0x12345678)
        after=bytes(emu.mem_read(item,8))
        assert after==expected,(flag,after.hex(),expected.hex())
        prefix_cases.append({"initial":original.hex(),"before_final_helper":after.hex(),"trace_tail":trace})
    # The prior row geometry acceptance established that the real BCSV
    # row backreference requires no mutation. Use the original 6426 row
    # and the CRC-derived mapping table as an explicitly synthetic loader.
    representative_index=next(idx for idx,b in enumerate(irows)
        if int.from_bytes(field(b,icols,"54706054"),"little")==6426)
    real_row=0x75000000+item_first+representative_index*len(irows[representative_index])
    assert bytes(emu.mem_read(real_row,len(irows[representative_index])))==irows[representative_index]
    mapping_adrp,mapping_add=struct.unpack("<II",raw(0x0277d5e0-BASE,8))
    mapping_info=add_imm(mapping_add);assert mapping_info
    direct_mapping=BASE+adrp_target(mapping_adrp,0x0277d5e0-BASE)+mapping_info["imm"]
    assert direct_mapping==0x05326ec0
    direct_page=direct_mapping&~4095
    if direct_page not in mapped_pages:
        emu.mem_map(direct_page,page_size,UC_PROT_READ|UC_PROT_WRITE)
        mapped_pages.add(direct_page)
    emu.mem_write(direct_mapping,struct.pack("<IIQ",len(irows),0,mapping_rows))
    pointer(primary_rows,real_row)
    pointer(secondary_rows,real_row)
    loaded_prefix_cases=[]
    for flag in (0,4,0x80,0xfc):
        original=struct.pack("<HBBI",6426,0x5a,flag,0x12345678)
        emu.mem_write(item,original)
        trace=execute_prefix(init_helper,final_init,item)
        expected=struct.pack("<HBBI",6426,0x5a,flag&0x80,0x12345678)
        after=bytes(emu.mem_read(item,8))
        assert after==expected,(flag,after.hex(),expected.hex())
        assert "0x277d5fc" in trace,(flag,trace)
        loaded_prefix_cases.append({"initial":original.hex(),"before_final_helper":after.hex(),
            "original_row_index":representative_index,"trace_tail":trace})
    # Execute the exact four virtual dispatch instructions with a relocated
    # original vtable address point. Stop just after the BLR returns.
    dispatch_cases=[]
    map_original(0x01c132f0,16)
    for name,(table_va,getter,literal) in domains.items():
        map_original(table_va+16,8)
        pointer(table_va+16,getter)
        pointer(item,table_va)
        emu.reg_write(UC_ARM64_REG_X19,item)
        emu.reg_write(UC_ARM64_REG_SP,sp)
        emu.emu_start(0x01c132f0,0x01c13300,count=32)
        assert emu.reg_read(UC_ARM64_REG_PC)==0x01c13300
        assert emu.reg_read(UC_ARM64_REG_X0)==literal
        dispatch_cases.append({"domain":name,"vptr":hex(table_va),"slot":16,"returned_pointer":hex(literal)})
    fixture_proof={"fixture_synthetic":True,"no_manager_full_initializer_returned":True,
        "no_manager_result":absent_result,"normalization_prefix_cases":prefix_cases,
        "virtual_dispatch_cases":dispatch_cases,"manager_resource_hit_fixture":True,
        "secondary_resource_row_missing":True,"production_resource_environment_verified":False,
        "full_loaded_resource_initializer_verified":False,"promotion_authorized":False}
    fixture_proof["stack_copy_vptr"]=hex(stack_vptr)
    fixture_proof["loaded_original_row_prefix_cases"]=loaded_prefix_cases
    fixture_proof["mapping_table_fixture_synthetic"]=True
    fixture_proof["mapping_input_proof"]=mapping_input_proof
    print("REMAKE_INITIALIZER_FIXTURE_PROOF",json.dumps(fixture_proof))
    # Execute the complete original kind-name resolver with unchanged BCSV
    # rows and a synthetic registry/cache. No internal instruction or call
    # is replaced. X8 is the AAPCS64 indirect-result address.
    from unicorn.arm64_const import UC_ARM64_REG_X8
    resolver_cfg=reachable(kind_entry,0x01ae2170)
    assert all(e["reason"]=="ret" for e in resolver_cfg["exits"]),resolver_cfg["exits"]
    assert not resolver_cfg["calls"],resolver_cfg["calls"]
    for r in resolver_cfg["instructions"]:map_original(int(r["va"],16),4)
    registry_slot=got_at(0x01ae1f90,0x01ae1f94)
    flag_got=got_at(0x01ae1fd0,0x01ae1fd8)
    cache_got=got_at(0x01ae1fd4,0x01ae1fdc)
    default_got=got_at(0x01ae20b8,0x01ae20c0)
    string_vptr_got=got_at(0x01ae2148,0x01ae214c)
    for addr in (flag_got,cache_got,default_got,string_vptr_got):
        map_original(addr,8)
    registry_page=registry_slot&~4095
    if registry_page not in mapped_pages:
        emu.mem_map(registry_page,page_size,UC_PROT_READ|UC_PROT_WRITE)
        mapped_pages.add(registry_page)
    registry=fixture+0x70000
    kind_ptrs=fixture+0x71000
    cache_flag=fixture+0x72000
    name_cache=fixture+0x72100
    default_global=fixture+0x72200
    default_string=fixture+0x72300
    wrapper=fixture+0x72400
    output=fixture+0x72500
    string_base=fixture+0x72600
    pointer(registry_slot,registry)
    u32(registry+0x1c0,len(krows))
    u32(registry+0x1b0,len(krows))
    pointer(registry+0x1b8,kind_ptrs)
    for idx,row in enumerate(krows):
        pointer(kind_ptrs+8*idx,0x74000000+kind_first+idx*len(row))
    pointer(flag_got,cache_flag)
    pointer(cache_got,name_cache)
    pointer(default_got,default_global)
    pointer(default_global,default_string)
    emu.mem_write(default_string,b"\0")
    # Preserve the actual relocated string-wrapper address point if known.
    string_target=relative(string_vptr_got)
    if isinstance(string_target,int):
        string_base=BASE+string_target
    pointer(string_vptr_got,string_base)
    expected_pointer=0x74000000+kind_first+116*len(krows[116])+kcols["87BF00E8"][0]
    expected_bytes=b"Bromide\0"
    assert bytes(emu.mem_read(expected_pointer,len(expected_bytes)))==expected_bytes
    # Cold BCSV descriptor scans can exceed the original leaf-function
    # allowance of 128 instructions. Retain a bounded resolver-specific budget.
    resolver_cases=[]
    for cache_mode in ("cold","warm"):
        if cache_mode=="warm":assert struct.unpack("<I",bytes(emu.mem_read(name_cache+0x70,4)))[0]==53
        for idx in photo_row_indices:
            if cache_mode=="cold":
                emu.mem_write(cache_flag,b"\0")
                emu.mem_write(name_cache,b"\0"*0x80)
            pointer(wrapper+0x10,0x75000000+item_first+idx*len(irows[idx]))
            emu.mem_write(output,b"\xff"*16)
            emu.reg_write(UC_ARM64_REG_X8,output)
            execute(kind_entry,wrapper,budget=2048)
            actual_vptr,actual_pointer=struct.unpack("<QQ",bytes(emu.mem_read(output,16)))
            assert actual_vptr==string_base+16
            assert actual_pointer==expected_pointer,(idx,cache_mode,hex(actual_pointer),hex(expected_pointer))
            assert bytes(emu.mem_read(actual_pointer,len(expected_bytes)))==expected_bytes
            assert struct.unpack("<I",bytes(emu.mem_read(name_cache+0x70,4)))[0]==53
            resolver_cases.append({"row":idx,"cache_mode":cache_mode,"pointer":hex(actual_pointer)})
    assert len(resolver_cases)==958
    # Negative control: with a null input row the original code chooses
    # the sentinel kind 188, rather than the representative photo kind.
    pointer(wrapper+0x10,0)
    emu.reg_write(UC_ARM64_REG_X8,output)
    execute(kind_entry,wrapper,budget=2048)
    neg_vptr,neg_pointer=struct.unpack("<QQ",bytes(emu.mem_read(output,16)))
    neg_expected=0x74000000+kind_first+188*len(krows[188])+kcols["87BF00E8"][0]
    assert neg_vptr==string_base+16 and neg_pointer==neg_expected and neg_pointer!=expected_pointer
    resolver_proof={"instruction_budget_per_call":2048,"original_code_executed":True,"original_bcsv_rows_unmodified":True,
        "cold_cache_cases":479,"warm_cache_cases":479,"null_row_control_cases":1,
        "kind_resolver_cfg_instruction_count":len(resolver_cfg["instructions"]),
        "registry_slot":hex(registry_slot),"cache_offset":53,"expected_name":"Bromide",
        "returned_name_pointer":hex(expected_pointer),"cases":resolver_cases,
        "synthetic_registry_and_mapping":True,"string_wrapper_relocation_backed":isinstance(string_target,int),
        "production_loader_verified":False,"promotion_authorized":False}
    print("REMAKE_FULL_KIND_RESOLVER_PROOF",json.dumps({k:v for k,v in resolver_proof.items() if k!="cases"}))
















    # Verify ordinary formatter call arguments using the original
    # branch suffix, and an independently validated native ID resolver.
    # Do not call or emulate an imported VSNPrintf implementation here.
    from unicorn.arm64_const import UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3,UC_ARM64_REG_X4,UC_ARM64_REG_X20,UC_ARM64_REG_X21,UC_ARM64_REG_X22,UC_ARM64_REG_X23
    format_va=0x040bb5b5
    map_original(format_va,16)
    map_original(0x01c134fc,0x18)
    assert bytes(emu.mem_read(format_va,len(b"%s_%05d_%d\0")))==b"%s_%05d_%d\0"
    formatter_args=[]
    for ident in photo_ids:
        emu.mem_write(item,struct.pack("<Q",ident))
        actual_id=execute(id_helper,item)
        assert actual_id==ident
        for slot in range(8):
            emu.reg_write(UC_ARM64_REG_SP,sp)
            emu.reg_write(UC_ARM64_REG_X20,slot)
            emu.reg_write(UC_ARM64_REG_X22,actual_id)
            emu.reg_write(UC_ARM64_REG_X23,expected_pointer)
            emu.emu_start(0x01c134fc,0x01c13514,count=32)
            assert emu.reg_read(UC_ARM64_REG_PC)==0x01c13514
            args=[emu.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3,UC_ARM64_REG_X4)]
            assert args==[sp+0x10,format_va,expected_pointer,ident,slot],(ident,slot,args)
            formatter_args.append({"id":ident,"slot":slot,"expected_key":f"Bromide_{ident:05d}_{slot}"})
    formatter_argument_proof={"ordinary_branch_cases":len(formatter_args),
        "format_literal":"%s_%05d_%d","native_argument_setup_verified":True,
        "prefix":"Bromide","cases":formatter_args,
        "native_formatter_import_executed":False,"special_branch_verified":False,"promotion_authorized":False}
    print("REMAKE_FORMATTER_ARGUMENT_PROOF",json.dumps({k:v for k,v in formatter_argument_proof.items() if k!="cases"}),flush=True)
    # Recover the representative loaded final initializer up to its first
    # kind-specific helper, and verify that the original mapped row follows
    # the ordinary kind 116 branch rather than the special item branches.
    final_vptr_got=got_at(0x0277f2c0,0x0277f2c8)
    final_vptr_target=relative(final_vptr_got)
    assert isinstance(final_vptr_target,int)
    map_original(final_vptr_got,8)
    pointer(final_vptr_got,BASE+final_vptr_target)
    final_prefix_cases=[]
    for flag in (0,0x80):
        original=struct.pack("<HBBI",6426,0x5a,flag,0x12345678)
        emu.mem_write(item,original)
        trace=execute_prefix(final_init,0x0277f528,item)
        after=bytes(emu.mem_read(item,8))
        assert after[:4]==original[:4],(flag,after.hex())
        assert "0x277f4a4" in trace,(flag,trace)
        assert emu.reg_read(UC_ARM64_REG_X0)==emu.reg_read(UC_ARM64_REG_SP)
        final_prefix_cases.append({"initial":original.hex(),"before_kind_helper":after.hex(),
            "trace_tail":trace,"stop":"0x0277f528"})
    final_prefix_proof={"cases":final_prefix_cases,"original_final_initializer_prefix_executed":True,
        "kind_helper_target":hex(bl_target(0x0277f528)),
        "stack_vptr_relocation":hex(BASE+final_vptr_target),
        "full_loaded_final_initializer_verified":False,"promotion_authorized":False}
    print("REMAKE_FINAL_LOADED_PREFIX",json.dumps(final_prefix_proof),flush=True)
    # Close the exact type predicate callee and collect all original
    # instructions/calls before attempting loaded execution past it.
    kind_predicate=bl_target(0x0277f528)
    assert kind_predicate==0x01af0020
    predicate_cfg=reachable(kind_predicate,kind_predicate+0x800)
    predicate_proof={"entry":hex(kind_predicate),"instruction_count":len(predicate_cfg["instructions"]),
        "calls":predicate_cfg["calls"],"exits":predicate_cfg["exits"],"cfg":predicate_cfg,
        "loaded_execution_verified":False}
    print("REMAKE_FINAL_KIND_PREDICATE",json.dumps(predicate_proof),flush=True)
    # Trace the exact representative-ID branch, including its real
    # initializer and ID helper. Keep the managers absent for this
    # isolated test; loaded final initializer is still a separate gate.
    # W24 is the original kind comparison input, not an inferred return
    # from the message method. W25 is the literal 116 comparison value.
    from unicorn.arm64_const import UC_ARM64_REG_X24,UC_ARM64_REG_X25
    map_original(0x01c134c4,0x50)
    pointer(primary_global,0);pointer(secondary_global,0)
    special_args=[]
    for ident in photo_ids:
        for slot in range(8):
            emu.reg_write(UC_ARM64_REG_SP,sp)
            emu.reg_write(UC_ARM64_REG_X24,116)
            emu.reg_write(UC_ARM64_REG_X25,116)
            emu.reg_write(UC_ARM64_REG_X20,slot)
            emu.reg_write(UC_ARM64_REG_X22,ident)
            emu.reg_write(UC_ARM64_REG_X23,expected_pointer)
            emu.mem_write(sp,b"\xa5"*0x40)
            emu.emu_start(0x01c134c4,0x01c13514,count=2048)
            assert emu.reg_read(UC_ARM64_REG_PC)==0x01c13514,(ident,slot,hex(emu.reg_read(UC_ARM64_REG_PC)))
            args=[emu.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3,UC_ARM64_REG_X4)]
            assert args==[sp+0x10,format_va,expected_pointer,6426,slot],(ident,slot,args)
            assert bytes(emu.mem_read(sp,8))==struct.pack("<Q",6426)
            special_args.append({"input_id":ident,"slot":slot,"representative_id":6426,
                "expected_key":f"Bromide_06426_{slot}"})
    pointer(primary_global,manager);pointer(secondary_global,secondary_table)
    special_proof={"cases":special_args,"special_branch_cases":len(special_args),
        "original_compare_and_branch_executed":True,"representative_initializer_executed":True,
        "native_id_helper_executed":True,"representative_id":6426,"kind_comparison_fixture":116,
        "no_manager_initializer_environment":True,"full_message_method_executed":False,
        "loaded_representative_initializer_verified":False,"promotion_authorized":False}
    print("REMAKE_SPECIAL_FORMATTER_ARGUMENTS",json.dumps({k:v for k,v in special_proof.items() if k!="cases"}),flush=True)
    # Use the same accepted mapping and unmodified ItemKind rows to execute
    # the type predicate. Its descriptor cache shares the name resolver's
    # flag/cache pointers; the 0x18 slot is initialized to the native -1
    # sentinel, not an invented field offset or return value.
    assert "4C9BA961" in kcols
    predicate_off,predicate_size=kcols["4C9BA961"]
    assert predicate_size>=2
    representative_value=struct.unpack("<h",field(krows[116],kcols,"4C9BA961")[:2])[0]
    predicate_values=[struct.unpack("<h",field(row,kcols,"4C9BA961")[:2])[0] for row in krows]
    print("REMAKE_PREDICATE_FIELD",json.dumps({"hash":"4C9BA961","offset":predicate_off,
        "size":predicate_size,"bromide_value":representative_value,
        "value_counts":dict(__import__("collections").Counter(predicate_values))}),flush=True)
    assert got_at(0x01af010c,0x01af0114)==flag_got
    assert got_at(0x01af0110,0x01af0118)==cache_got
    for r in predicate_cfg["instructions"]:map_original(int(r["va"],16),4)
    nested_predicate=bl_target(0x01af0294)
    assert nested_predicate==bl_target(0x01af02a0)==0x01b032d0
    nested_cfg=reachable(nested_predicate,nested_predicate+0x800)
    print("REMAKE_NESTED_KIND_PREDICATE",json.dumps(nested_cfg),flush=True)
    # For field values below 2 the original predicate must return false
    # without the nested call. Test every actual photo resource row when
    # that branch is supported by the original resource value.
    predicate_cases=[]
    if representative_value<2:
        for cache_mode in ("cold","warm"):
            for idx in photo_row_indices:
                if cache_mode=="cold":
                    emu.mem_write(cache_flag,b"\0")
                    emu.mem_write(name_cache,b"\xff"*0x80)
                pointer(wrapper+0x10,0x75000000+item_first+idx*len(irows[idx]))
                u32(wrapper+8,photo_ids[0])
                ret=execute(kind_predicate,wrapper,budget=2048)
                assert ret==0,(idx,cache_mode,ret)
                assert struct.unpack("<I",bytes(emu.mem_read(name_cache+0x18,4)))[0]==predicate_off
                predicate_cases.append({"row":idx,"cache_mode":cache_mode,"result":ret})
        assert len(predicate_cases)==958
    predicate_proof["resource_field"]={"hash":"4C9BA961","offset":predicate_off,
        "size":predicate_size,"bromide_value":representative_value}
    predicate_proof["native_resource_cases"]=predicate_cases
    predicate_proof["loaded_execution_verified"]=len(predicate_cases)==958
    predicate_proof["nested_cfg"]=nested_cfg
    print("REMAKE_PREDICATE_RESOURCE_EXECUTION",json.dumps({"cases":len(predicate_cases),
        "bromide_value":representative_value,"field_offset":predicate_off,
        "nested_call_required":representative_value>=2,
        "original_mapping_artifact_verified":mapping_input_proof["native_artifact_verified"]}),flush=True)
    # Capture the next original final-helper block after the predicate.
    # Actual execution is conditional on the resource-backed return value,
    # and no unknown helper is patched out.
    next_final_window=window(0x0277f528,0x0277f780)
    print("REMAKE_FINAL_INITIALIZER_SUFFIX",json.dumps(next_final_window),flush=True)
    predicate_proof["final_initializer_suffix"]=next_final_window
    # Consume the independently executed second native mapping and validate
    # every row against the accepted original English hash records.
    dual_mapping_proof={"secondary_artifact_verified":False,"full_loaded_initializer_cases":0,
        "promotion_authorized":False}
    if a.secondary_mapping or a.secondary_records:
        assert a.secondary_mapping and a.secondary_records
        assert mapping_input_proof["native_artifact_verified"]
        secondary_bytes=a.secondary_mapping.read_bytes()
        secondary_records=a.secondary_records.read_bytes()
        assert sha(secondary_bytes)=="aab45e080492b4cd8913599305e7e3b32abd292b989bc82b66f45145a7fe41f3"
        assert sha(secondary_records)=="b41825ce9d9e067f032a559bd7b993c46f7c3671778c42c33cdcdb89478236fc"
        act_by_hash=dict(struct.iter_unpack("<II",secondary_records))
        assert len(act_by_hash)==82 and set(act_by_hash.values())==set(range(82))
        assert act_by_hash[0xa173137d]==69
        assert icols["F1246E5F"]==(48,4)
        act_indices=[act_by_hash[int.from_bytes(field(row,icols,"F1246E5F"),"little")] for row in irows]
        assert secondary_bytes==struct.pack("<"+"H"*len(act_indices),*act_indices)
        assert all(act_indices[i]==69 and candidate_indices[i]==116 for i in photo_row_indices)
        wa,qa=struct.unpack("<II",raw(0x0277f5a0-BASE,8))
        ai=add_imm(qa);assert ai
        act_global=BASE+adrp_target(wa,0x0277f5a0-BASE)+ai["imm"]
        assert act_global==0x05326d48
        act_array=fixture+0x80000
        emu.mem_write(act_array,secondary_bytes)
        emu.mem_write(act_global,struct.pack("<IIQ",len(irows),0,act_array))
        assert got_at(0x01b03364,0x01b03368)==0x04bc0048
        act_got=got_at(0x01b03364,0x01b03368)
        map_original(act_got,8);pointer(act_got,act_global)
        dual_mapping_proof={"secondary_artifact_verified":True,"source_run":47002108883,
            "secondary_sha256":sha(secondary_bytes),"secondary_records_sha256":sha(secondary_records),
            "independent_row_comparison":len(act_indices),"photo_rows":len(photo_row_indices),
            "itemkind_index":116,"interaction_index":69,"direct_mapping":hex(act_global),
            "synthetic_resource_manager":True,"promotion_authorized":False}
        print("REMAKE_DUAL_MAPPING_INPUT",json.dumps(dual_mapping_proof),flush=True)
        # Run the complete original initializer, including the actual final
        # helper and resource-backed predicate, not a patched return.
        # For each original physical row expose only its own ID in both
        # resource manager lookup fixtures. No game loader is simulated.
        full_cases=[]
        for idx in photo_row_indices:
            ident=int.from_bytes(field(irows[idx],icols,"54706054"),"little")
            row=0x75000000+item_first+idx*len(irows[idx])
            assert ident not in (0x1618,0x315a,0x3805,0x342f),(ident,"special id")
            for t,rows in ((primary_table,primary_rows),(secondary_table,secondary_rows)):
                u16(t+0x1f8,ident);pointer(rows,row)
            for flag in (0,4,0x80,0xfc):
                original=struct.pack("<HBBI",ident,0x5a,flag,0x12345678)
                expected=struct.pack("<HBBI",ident,0x5a,flag&0x80,0x12345678)
                emu.mem_write(item,original)
                try:
                    execute(init_helper,item,budget=4096)
                    after=bytes(emu.mem_read(item,8))
                    assert after==expected,(ident,flag,after.hex(),expected.hex())
                except (UcError,AssertionError):
                    print("REMAKE_FULL_LOADED_INITIALIZER_FAULT",json.dumps({"id":ident,
                        "row":idx,"flag":flag,"pc":hex(emu.reg_read(UC_ARM64_REG_PC)),
                        "lr":hex(emu.reg_read(UC_ARM64_REG_X30)),
                        "item":bytes(emu.mem_read(item,8)).hex()}),flush=True)
                    raise
                full_cases.append({"id":ident,"row":idx,"initial":original.hex(),"result":after.hex()})
        assert len(full_cases)==479*4
        assert bytes(emu.mem_read(act_array,len(secondary_bytes)))==secondary_bytes
        assert bytes(emu.mem_read(mapping_rows,len(expected_mapping_bytes)))==expected_mapping_bytes
        dual_mapping_proof["full_loaded_initializer_cases"]=len(full_cases)
        dual_mapping_proof["cases"]=full_cases
        dual_mapping_proof["full_loaded_photo_initializer_verified"]=True
        print("REMAKE_FULL_LOADED_PHOTO_INITIALIZER",json.dumps({k:v for k,v in dual_mapping_proof.items() if k!="cases"}),flush=True)
        # Publish a sparse but complete photo ID lookup table including
        # the representative 6426. Both resource managers now remain
        # present during the original special branch and its initializer.
        lo=min(photo_ids);hi=max(photo_ids);span=hi-lo+1
        assert lo<=6426<=hi and len(photo_ids)==479
        full_primary_rows=0x77000000
        full_secondary_rows=0x77100000
        table_size=(span*8+4095)&~4095
        assert table_size<=0x100000
        for base in (full_primary_rows,full_secondary_rows):
            assert all(base+table_size<=lo_addr or base>hi_addr
                for lo_addr,hi_addr,_ in emu.mem_regions()),hex(base)
            emu.mem_map(base,table_size,UC_PROT_READ|UC_PROT_WRITE)
        for t,rows in ((primary_table,full_primary_rows),(secondary_table,full_secondary_rows)):
            u16(t+0x1f8,lo);u32(t+0x1d8,span);pointer(t+0x1e0,rows)
        for idx in photo_row_indices:
            ident=int.from_bytes(field(irows[idx],icols,"54706054"),"little")
            row=0x75000000+item_first+idx*len(irows[idx])
            pointer(full_primary_rows+(ident-lo)*8,row)
            pointer(full_secondary_rows+(ident-lo)*8,row)
        # Verify the representative branch with its real loaded resource
        # row and full original initialization. Trace actual call entry
        # and final initializer return, rather than infer from output.
        loaded_special_cases=[]
        trace_counts={"initializer":0,"final_initializer":0,"final_return":0,"predicate":0,"id_helper":0}
        sites={init_helper:"initializer",final_init:"final_initializer",0x0277f774:"final_return",
            kind_predicate:"predicate",id_helper:"id_helper"}
        def count_calls(uc,addr,size,user):
            if addr in sites:trace_counts[sites[addr]]+=1
        emu.ctl_flush_tb()
        hooks=[emu.hook_add(UC_HOOK_CODE,count_calls,begin=addr,end=addr) for addr in sites]
        try:
            for ident in photo_ids:
                for slot in range(8):
                    emu.reg_write(UC_ARM64_REG_SP,sp)
                    emu.reg_write(UC_ARM64_REG_X24,116)
                    emu.reg_write(UC_ARM64_REG_X25,116)
                    emu.reg_write(UC_ARM64_REG_X20,slot)
                    emu.reg_write(UC_ARM64_REG_X22,ident)
                    emu.reg_write(UC_ARM64_REG_X23,expected_pointer)
                    emu.mem_write(sp,b"\xa5"*0x40)
                    emu.emu_start(0x01c134c4,0x01c13514,count=4096)
                    assert emu.reg_read(UC_ARM64_REG_PC)==0x01c13514
                    args=[emu.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3,UC_ARM64_REG_X4)]
                    assert args==[sp+0x10,format_va,expected_pointer,6426,slot],(ident,slot,args)
                    assert bytes(emu.mem_read(sp,8))==struct.pack("<Q",6426)
                    loaded_special_cases.append({"input_id":ident,"slot":slot,"representative_id":6426,
                        "expected_key":f"Bromide_06426_{slot}"})
        finally:
            for hook in hooks:emu.hook_del(hook)
            emu.ctl_flush_tb()
        assert len(loaded_special_cases)==3832
        for key in ("initializer","final_initializer","final_return","predicate"):
            assert trace_counts[key]==3832,(key,trace_counts)
        loaded_special_proof={"cases":loaded_special_cases,"case_count":len(loaded_special_cases),
            "trace_counts":trace_counts,"resource_managers_present":True,
            "sparse_original_photo_rows":479,"id_table_span":span,"representative_id":6426,
            "kind_comparison_fixture":116,"native_formatter_import_executed":False,
            "full_message_method_executed":False,"production_loader_verified":False,"promotion_authorized":False}
        dual_mapping_proof["loaded_special_branch"]=loaded_special_proof
        print("REMAKE_LOADED_SPECIAL_BRANCH",json.dumps({k:v for k,v in loaded_special_proof.items() if k!="cases"}),flush=True)
        # Recover the preceding original message-method block and its
        # callees. This must independently establish W24 before treating
        # the tested special branch as the live path for every photo.
        selection_window=window(0x01c13270,0x01c134cc)
        print("REMAKE_MESSAGE_SELECTION_WINDOW",json.dumps(selection_window),flush=True)
        selection_calls=[]
        for r in selection_window:
            ins=decode_at(int(r["va"],16))
            if ins.mnemonic=="bl":
                va=int(r["va"],16);callee=bl_target(va)
                selection_calls.append({"site":hex(va),"target":hex(callee),"prefix":window(callee,callee+0x80)})
        dual_mapping_proof["message_selection_calls"]=selection_calls
        print("REMAKE_MESSAGE_SELECTION_CALLS",json.dumps(selection_calls),flush=True)
        # Execute from the original message-method entry to the wrapper
        # destructor call setup. The original resource lookup and mapped
        # row arithmetic must produce W24=116, without pre-seeding W24.
        map_original(0x01c13270,0x01c134b4-0x01c13270)
        buffer_got=got_at(0x01c133ec,0x01c133f4)
        buffer_target=relative(buffer_got)
        assert isinstance(buffer_target,int)
        map_original(buffer_got,8);pointer(buffer_got,BASE+buffer_target)
        receiver=fixture+0x90000
        destructor_slot=string_base+16+0x18
        destructor_raw=relative(destructor_slot)
        destructor_evidence={"slot":hex(destructor_slot),"relocation_backed":isinstance(destructor_raw,int)}
        if isinstance(destructor_raw,int):
            destructor_va=BASE+destructor_raw
            destructor_evidence["target"]=hex(destructor_va)
            destructor_evidence["prefix"]=window(destructor_va,destructor_va+0x80)
        print("REMAKE_STRING_WRAPPER_DESTRUCTOR",json.dumps(destructor_evidence),flush=True)
        # Only execute the relocated destructor automatically when the
        # original CFG is closed and contains no further calls.
        destructor_cfg=None
        if isinstance(destructor_raw,int):
            destructor_cfg=reachable(destructor_va,destructor_va+0x400)
            print("REMAKE_STRING_WRAPPER_DESTRUCTOR_CFG",json.dumps(destructor_cfg),flush=True)
            if not destructor_cfg["calls"] and all(e["reason"]=="ret" for e in destructor_cfg["exits"]):
                for r in destructor_cfg["instructions"]:map_original(int(r["va"],16),4)
                map_original(destructor_slot,8)
                pointer(destructor_slot,destructor_va)
                destructor_evidence["closed_leaf_candidate"]=True
        message_cases=[]
        for name,(table_va,getter,literal) in domains.items():
            pointer(receiver,table_va)
            for ident in photo_ids:
                slot=ident%8
                emu.mem_write(item,struct.pack("<Q",ident))
                emu.reg_write(UC_ARM64_REG_X1,item)
                emu.reg_write(UC_ARM64_REG_X2,slot)
                emu.reg_write(UC_ARM64_REG_X24,0x24242424)
                emu.reg_write(UC_ARM64_REG_X25,0x25252525)
                trace=execute_prefix(0x01c13270,0x01c134b4,receiver)
                actual_kind=emu.reg_read(UC_ARM64_REG_X24)&0xffffffff
                comparison=emu.reg_read(UC_ARM64_REG_X25)&0xffffffff
                frame=emu.reg_read(UC_ARM64_REG_X29)
                resolved_vptr,resolved_name=struct.unpack("<QQ",bytes(emu.mem_read(frame-0x28,16)))
                assert actual_kind==comparison==116,(name,ident,actual_kind,comparison)
                assert resolved_vptr==string_base+16 and resolved_name==expected_pointer
                assert emu.reg_read(UC_ARM64_REG_X22)==ident
                assert emu.reg_read(UC_ARM64_REG_X20)==slot
                assert emu.reg_read(UC_ARM64_REG_X21)==literal
                message_cases.append({"domain":name,"input_id":ident,"slot":slot,
                    "kind":actual_kind,"comparison":comparison,"prefix":"Bromide"})
        assert len(message_cases)==479*5
        selection_proof={"cases":message_cases,"case_count":len(message_cases),
            "original_method_entry_executed":True,"native_resource_lookup_executed":True,
            "native_kind_comparison_produced":True,"kind_comparison_fixture":False,
            "destructor_evidence":destructor_evidence,"stop_before_destructor":"0x01c134b4",
            "full_message_method_executed":False,"promotion_authorized":False}
        dual_mapping_proof["message_selection_proof"]=selection_proof
        print("REMAKE_NATIVE_MESSAGE_SELECTION",json.dumps({k:v for k,v in selection_proof.items() if k!="cases"}),flush=True)
        # For a closed leaf destructor, attempt the original continuation
        # through the comparison and representative initialization.
        # The call-argument trace is separate from the external formatter.
        if destructor_evidence.get("closed_leaf_candidate"):
            linked_cases=[]
            # No pre-seeded kind comparison or prefix. Execute the original
            # entry, then continue the live register and stack state.
            for name,(table_va,getter,literal) in domains.items():
                pointer(receiver,table_va)
                for slot in range(8):
                    emu.mem_write(item,struct.pack("<Q",6426))
                    emu.reg_write(UC_ARM64_REG_X1,item)
                    emu.reg_write(UC_ARM64_REG_X2,slot)
                    execute_prefix(0x01c13270,0x01c134b4,receiver)
                    frame=emu.reg_read(UC_ARM64_REG_X29)
                    live_sp=emu.reg_read(UC_ARM64_REG_SP)
                    emu.emu_start(0x01c134b4,0x01c13514,count=4096)
                    assert emu.reg_read(UC_ARM64_REG_PC)==0x01c13514
                    assert emu.reg_read(UC_ARM64_REG_X29)==frame
                    assert emu.reg_read(UC_ARM64_REG_SP)==live_sp
                    args=[emu.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3,UC_ARM64_REG_X4)]
                    assert args==[live_sp+0x10,format_va,expected_pointer,6426,slot],(name,slot,args)
                    linked_cases.append({"domain":name,"id":6426,"slot":slot,"key":f"Bromide_06426_{slot}"})
            selection_proof["linked_representative_cases"]=linked_cases
            print("REMAKE_LINKED_MESSAGE_ARGUMENTS",json.dumps({"cases":len(linked_cases),
                "native_destructor_executed":True,"native_selection_and_initializer_executed":True,
                "external_formatter_executed":False,"promotion_authorized":False}),flush=True)
            # All 479 real photo IDs, all eight slots and five actual
            # Getter domains. Run the original message method in one
            # uninterrupted interval, up to the native formatter call.
            full_message_cases=[]
            emu.ctl_flush_tb()
            for name,(table_va,getter,literal) in domains.items():
                pointer(receiver,table_va)
                for ident in photo_ids:
                    emu.mem_write(item,struct.pack("<Q",ident))
                    for slot in range(8):
                        emu.reg_write(UC_ARM64_REG_SP,sp)
                        emu.reg_write(UC_ARM64_REG_X30,stop)
                        emu.reg_write(UC_ARM64_REG_X0,receiver)
                        emu.reg_write(UC_ARM64_REG_X1,item)
                        emu.reg_write(UC_ARM64_REG_X2,slot)
                        emu.reg_write(UC_ARM64_REG_X24,0x24242424)
                        emu.reg_write(UC_ARM64_REG_X25,0x25252525)
                        emu.emu_start(0x01c13270,0x01c13514,count=4096)
                        assert emu.reg_read(UC_ARM64_REG_PC)==0x01c13514,(name,ident,slot,hex(emu.reg_read(UC_ARM64_REG_PC)))
                        live_sp=emu.reg_read(UC_ARM64_REG_SP)
                        assert live_sp==sp-0xe0
                        args=[emu.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3,UC_ARM64_REG_X4)]
                        assert args==[live_sp+0x10,format_va,expected_pointer,6426,slot],(name,ident,slot,args)
                        assert emu.reg_read(UC_ARM64_REG_X21)==literal
                        assert bytes(emu.mem_read(item,8))==struct.pack("<Q",ident)
                        full_message_cases.append({"domain":name,"id":ident,"slot":slot,
                            "member":f"STR_Remake_{name}","key":f"Bromide_06426_{slot}"})
            assert len(full_message_cases)==479*8*5
            selection_proof["all_photo_message_argument_cases"]=full_message_cases
            print("REMAKE_ALL_PHOTO_MESSAGE_ARGUMENTS",json.dumps({"cases":len(full_message_cases),
                "original_method_contiguous":True,"kind_comparison_fixture":False,
                "native_formatter_call_reached":True,"external_formatter_executed":False,
                "promotion_authorized":False}),flush=True)
            # Extend the original execution to the imported VSNPrintf
            # call boundary. Validate actual AAPCS64 va_list construction
            # and the argument values in the saved general-register area.
            import_entry=0x038d12f4
            assert bl_target(import_entry)==int(formatter_import["plt"],16)
            map_original(formatter,import_entry-formatter+4)
            va_cases=[]
            for name,(table_va,getter,literal) in domains.items():
                pointer(receiver,table_va)
                for ident in (min(photo_ids),6426,max(photo_ids)):
                    for slot in range(8):
                        emu.mem_write(item,struct.pack("<Q",ident))
                        emu.reg_write(UC_ARM64_REG_SP,sp)
                        emu.reg_write(UC_ARM64_REG_X30,stop)
                        emu.reg_write(UC_ARM64_REG_X0,receiver)
                        emu.reg_write(UC_ARM64_REG_X1,item)
                        emu.reg_write(UC_ARM64_REG_X2,slot)
                        emu.emu_start(0x01c13270,import_entry,count=4096)
                        assert emu.reg_read(UC_ARM64_REG_PC)==import_entry
                        buf,capacity,fmt_ptr,va_ptr=[emu.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3)]
                        assert buf==sp-0xe0+0x24 and capacity==64 and fmt_ptr==format_va
                        stack_arg,gr_top,vr_top,gr_offs,vr_offs=struct.unpack("<QQQii",bytes(emu.mem_read(va_ptr,32)))
                        assert gr_offs==-48 and vr_offs==-128
                        arg_base=gr_top+gr_offs
                        prefix,rep,index=struct.unpack("<QQQ",bytes(emu.mem_read(arg_base,24)))
                        assert prefix==expected_pointer and rep&0xffffffff==6426 and index&0xffffffff==slot
                        va_cases.append({"domain":name,"id":ident,"slot":slot,
                            "capacity":capacity,"gr_offs":gr_offs,"vr_offs":vr_offs,
                            "key":f"Bromide_06426_{slot}"})
            assert len(va_cases)==120
            selection_proof["native_formatter_va_list_cases"]=va_cases
            print("REMAKE_NATIVE_FORMATTER_VA_LIST",json.dumps({"cases":len(va_cases),
                "original_formatter_wrapper_executed":True,"import_symbol":formatter_import["symbol"],
                "buffer_capacity":64,"gr_offs":-48,"vr_offs":-128,
                "external_formatter_executed":False,"promotion_authorized":False}),flush=True)
            # Preserve downstream lookup CFG for further resource ownership
            # proof; do not claim the imported formatter has been executed.
            lookup_cfg=reachable(lookup,lookup+0x1000)
            selection_proof["lookup_cfg"]=lookup_cfg
            print("REMAKE_NATIVE_MESSAGE_LOOKUP_CFG",json.dumps(lookup_cfg),flush=True)
            # Execute the original formatter wrapper, returning through an
            # explicit host compatibility implementation of the imported
            # VSNPrintf ABI. This is NOT the original Nintendo library.
            # The original caller constructs both lookup string wrappers.
            plt_va=int(formatter_import["plt"],16)
            map_original(formatter,0xc0)
            map_original(plt_va,16)
            lookup_call=0x01c13538
            map_original(0x01c13514,lookup_call-0x01c13514+4)
            resource_got=got_at(0x01c13518,0x01c13520)
            resource_base=relative(resource_got)
            assert isinstance(resource_base,int)
            resource_vptr=BASE+resource_base+16
            map_original(resource_got,8);pointer(resource_got,BASE+resource_base)
            buffer_vptr=BASE+buffer_target+16
            fmt_count=[0]
            def host_vsnprintf(uc,addr,size,user):
                buf,cap,fmt_ptr,ap=[uc.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3)]
                assert cap==64 and fmt_ptr==format_va
                assert bytes(uc.mem_read(fmt_ptr,len(b"%s_%05d_%d")+1))==b"%s_%05d_%d"+bytes(1)
                _,gr,_,go,vo=struct.unpack("<QQQii",bytes(uc.mem_read(ap,32)))
                assert go==-48 and vo==-128
                p,ident,slot=struct.unpack("<QQQ",bytes(uc.mem_read(gr+go,24)))
                assert p==expected_pointer and ident&0xffffffff==6426 and 0<=slot<=7
                assert bytes(uc.mem_read(p,8))==b"Bromide"+bytes(1)
                key=("%s_%05d_%d"%("Bromide",ident&0xffffffff,slot&0xffffffff)).encode("ascii")
                assert len(key)<cap
                uc.mem_write(buf,key+bytes(1))
                uc.reg_write(UC_ARM64_REG_X0,len(key))
                uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                fmt_count[0]+=1
            emu.ctl_flush_tb()
            fmt_hook=emu.hook_add(UC_HOOK_CODE,host_vsnprintf,begin=plt_va,end=plt_va)
            lookup_cases=[]
            try:
                for name,(table_va,getter,literal) in domains.items():
                    pointer(receiver,table_va)
                    for ident in photo_ids:
                        emu.mem_write(item,struct.pack("<Q",ident))
                        for slot in range(8):
                            emu.reg_write(UC_ARM64_REG_SP,sp)
                            emu.reg_write(UC_ARM64_REG_X30,stop)
                            emu.reg_write(UC_ARM64_REG_X0,receiver)
                            emu.reg_write(UC_ARM64_REG_X1,item)
                            emu.reg_write(UC_ARM64_REG_X2,slot)
                            emu.emu_start(0x01c13270,lookup_call,count=4096)
                            assert emu.reg_read(UC_ARM64_REG_PC)==lookup_call,(name,ident,slot,hex(emu.reg_read(UC_ARM64_REG_PC)))
                            live_sp=emu.reg_read(UC_ARM64_REG_SP)
                            args=[emu.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3)]
                            assert live_sp==sp-0xe0 and args==[receiver+8,live_sp,live_sp+0x10,0]
                            rv,rp=struct.unpack("<QQ",bytes(emu.mem_read(args[1],16)))
                            kv,kp=struct.unpack("<QQ",bytes(emu.mem_read(args[2],16)))
                            assert (rv,rp)==(resource_vptr,literal)
                            assert (kv,kp)==(buffer_vptr,live_sp+0x24)
                            member=f"STR_Remake_{name}"
                            key=f"Bromide_06426_{slot}"
                            assert bytes(emu.mem_read(rp,len(member)+1))==member.encode()+bytes(1)
                            assert bytes(emu.mem_read(kp,len(key)+1))==key.encode()+bytes(1)
                            lookup_cases.append({"id":ident,"domain":name,"slot":slot,"member":member+".msbt","key":key})
            finally:
                emu.hook_del(fmt_hook);emu.ctl_flush_tb()
            assert fmt_count[0]==len(lookup_cases)==479*5*8
            lookup_boundary_proof={"cases":lookup_cases,"case_count":len(lookup_cases),
                "native_caller_and_formatter_wrapper_executed":True,
                "host_compatible_formatter_calls":fmt_count[0],
                "native_external_formatter_executed":False,
                "lookup_call_boundary_reached":True,"native_lookup_executed":False,
                "resource_wrapper_vptr":hex(resource_vptr),"key_wrapper_vptr":hex(buffer_vptr),
                "promotion_authorized":False}
            selection_proof["lookup_boundary_proof"]=lookup_boundary_proof
            print("REMAKE_LOOKUP_ARGUMENTS",json.dumps({k:v for k,v in lookup_boundary_proof.items() if k!="cases"}),flush=True)
            # Resolve the wrapper methods and recover the next native
            # message processing function's bounded CFG.
            wrapper_slots=[]
            for role,vptr in (("resource",resource_vptr),("key",buffer_vptr)):
                slot=vptr+0x18;dest=relative(slot)
                wrapper_slots.append({"role":role,"vptr":hex(vptr),"slot":hex(slot),
                    "target":hex(BASE+dest) if isinstance(dest,int) else None,
                    "prefix":window(BASE+dest,BASE+dest+0x80) if isinstance(dest,int) else []})
            core_target=bl_target(0x006f511c)
            assert core_target==0x03d4cd40
            core_cfg=reachable(core_target,core_target+0x1000)
            selection_proof["message_core_candidate_cfg"]=core_cfg
            selection_proof["lookup_wrapper_slots"]=wrapper_slots
            print("REMAKE_LOOKUP_WRAPPER_SLOTS",json.dumps(wrapper_slots),flush=True)
            print("REMAKE_MESSAGE_CORE_CFG",json.dumps(core_cfg),flush=True)
            # Resolve the second format literal and manager indirection
            # from original instruction words, not from guessed paths.
            member_format=literal_pair(0x03d4cdb8,0x03d4cdbc)
            member_format_va=int(member_format["literal_va"],16)
            manager_got=got_at(0x03d4cd5c,0x03d4cd64)
            manager_target=relative(manager_got)
            core_buffer_got=got_at(0x03d4cd8c,0x03d4cd94)
            core_buffer_target=relative(core_buffer_got)
            assert isinstance(manager_target,int) and isinstance(core_buffer_target,int)
            resource_find=bl_target(0x03d4ce10)
            label_find=bl_target(0x03d4ce38)
            output_copy=bl_target(0x03d4ce68)
            assert (resource_find,label_find,output_copy)==(0x03d54360,0x03b0d9a0,0x03d4ce90)
            resolver_layout={"format":member_format,"manager_got":hex(manager_got),
                "manager_global":hex(BASE+manager_target),"manager_member_offset":0x408,
                "nested_container_offset":8,"list_head_offset":0x10,"list_sentinel_offset":8,
                "list_node_offset_field":0x1c,"resource_find":hex(resource_find),
                "label_find":hex(label_find),"output_copy":hex(output_copy),
                "temporary_string_vptr":hex(BASE+core_buffer_target+16)}
            print("REMAKE_MESSAGE_RESOLVER_LAYOUT",json.dumps(resolver_layout),flush=True)
            downstream_cfg={}
            for role,target in (("resource_find",resource_find),("label_find",label_find),("output_copy",output_copy)):
                sub=reachable(target,target+0x1000)
                downstream_cfg[role]=sub
                print("REMAKE_MESSAGE_RESOLVER_CALLEE",role,json.dumps(sub),flush=True)
            selection_proof["resolver_layout"]=resolver_layout
            selection_proof["resolver_downstream_cfg"]=downstream_cfg
            # Test the real core-function prefix with one synthetic list
            # node; no resource-find result is injected. Accept only an
            # observed one-string format supported by the host adapter.
            template=member_format["literal"]
            if template.count("%s")==1 and template.count("%")==1:
                map_original(core_target,0x03d4ce14-core_target)
                map_original(member_format_va,len(template.encode())+1)
                map_original(manager_got,8)
                map_original(core_buffer_got,8)
                pointer(core_buffer_got,BASE+core_buffer_target)
                core_fixture=0x78000000
                assert all(core_fixture+0x10000<=lo or core_fixture>hi for lo,hi,_ in emu.mem_regions())
                emu.mem_map(core_fixture,0x10000,UC_PROT_READ|UC_PROT_WRITE)
                manager_cell=core_fixture
                message_manager=core_fixture+0x1000
                member408=core_fixture+0x2000
                container=core_fixture+0x3000
                list_object=core_fixture+0x4000
                output_wrapper=core_fixture+0x5000
                pointer(manager_got,manager_cell)
                pointer(manager_cell,message_manager)
                pointer(message_manager+0x408,member408)
                pointer(member408+8,container)
                pointer(container+0x10,list_object+0x20)
                u32(container+0x1c,0x20)
                pointer(list_object+0x28,container+8)
                resource_method=relative(resource_vptr+0x18)
                assert resource_method is not None
                map_original(resource_vptr+0x18,8)
                pointer(resource_vptr+0x18,BASE+resource_method)
                map_original(BASE+resource_method,4)
                core_fmt_calls=[0]
                def host_two_formats(uc,addr,size,user):
                    fmt_ptr=uc.reg_read(UC_ARM64_REG_X2)
                    if fmt_ptr==format_va:
                        host_vsnprintf(uc,addr,size,user)
                        return
                    buf,cap,ap=[uc.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X3)]
                    assert fmt_ptr==member_format_va and cap==256
                    _,gr,_,go,vo=struct.unpack("<QQQii",bytes(uc.mem_read(ap,32)))
                    assert go==-48 and vo==-128
                    p=struct.unpack("<Q",bytes(uc.mem_read(gr+go,8)))[0]
                    data=bytearray()
                    for n in range(128):
                        ch=bytes(uc.mem_read(p+n,1))
                        if ch==bytes(1):break
                        data.extend(ch)
                    else:raise AssertionError("unterminated member")
                    assert data.startswith(b"STR_Remake_")
                    value=(template%data.decode("ascii")).encode("utf8")
                    assert len(value)<cap
                    uc.mem_write(buf,value+bytes(1))
                    uc.reg_write(UC_ARM64_REG_X0,len(value))
                    uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                    core_fmt_calls[0]+=1
                emu.ctl_flush_tb()
                h=emu.hook_add(UC_HOOK_CODE,host_two_formats,begin=plt_va,end=plt_va)
                prefix_cases=[]
                try:
                    for name,(table_va,getter,literal) in domains.items():
                        pointer(receiver,table_va)
                        for slot in range(8):
                            emu.mem_write(item,struct.pack("<Q",6426))
                            emu.reg_write(UC_ARM64_REG_SP,sp)
                            emu.reg_write(UC_ARM64_REG_X30,stop)
                            emu.reg_write(UC_ARM64_REG_X0,receiver)
                            emu.reg_write(UC_ARM64_REG_X1,item)
                            emu.reg_write(UC_ARM64_REG_X2,slot)
                            emu.emu_start(0x01c13270,lookup_call,count=4096)
                            assert emu.reg_read(UC_ARM64_REG_PC)==lookup_call
                            resource_arg=emu.reg_read(UC_ARM64_REG_X1)
                            key_arg=emu.reg_read(UC_ARM64_REG_X2)
                            # Preserve the live caller's wrappers, then
                            # enter the core with a separate output object.
                            emu.reg_write(UC_ARM64_REG_X0,output_wrapper)
                            emu.reg_write(UC_ARM64_REG_X30,stop)
                            core_sp=emu.reg_read(UC_ARM64_REG_SP)
                            emu.emu_start(core_target,0x03d4ce10,count=4096)
                            assert emu.reg_read(UC_ARM64_REG_PC)==0x03d4ce10
                            assert emu.reg_read(UC_ARM64_REG_X0)==list_object
                            arg=emu.reg_read(UC_ARM64_REG_X1)
                            assert arg==core_sp-0x180+0x18
                            vptr,p,capacity=struct.unpack("<QQI",bytes(emu.mem_read(arg,20)))
                            assert vptr==BASE+core_buffer_target+16 and capacity==256
                            member=f"STR_Remake_{name}"
                            expected=(template%member).encode("utf8")+bytes(1)
                            assert bytes(emu.mem_read(p,len(expected)))==expected
                            assert emu.reg_read(UC_ARM64_REG_X20)==key_arg
                            assert bytes(emu.mem_read(resource_arg,16))==struct.pack("<QQ",resource_vptr,literal)
                            prefix_cases.append({"domain":name,"slot":slot,"resource_name":expected[:-1].decode("utf8")})
                finally:
                    emu.hook_del(h);emu.ctl_flush_tb()
                assert len(prefix_cases)==core_fmt_calls[0]==40
                resolver_prefix={"cases":prefix_cases,"case_count":len(prefix_cases),
                    "original_core_prefix_executed":True,"actual_list_node_address_verified":True,
                    "host_compatible_member_formatter":True,"synthetic_manager_and_container":True,
                    "resource_find_executed":False,"promotion_authorized":False}
                selection_proof["resolver_prefix_proof"]=resolver_prefix
                print("REMAKE_MESSAGE_RESOLVER_PREFIX",json.dumps({k:v for k,v in resolver_prefix.items() if k!="cases"}),flush=True)
                # Recover actual construction neighborhoods for the nested
                # message receiver at outer offset +8. Do not assume a
                # candidate virtual table is its real address point.
                nested_construction=[]
                for domain,group,store,call,offset in member_pairs:
                    evidence=window(store-0x80,store+0x80)
                    nested_construction.append({"domain":domain,"group":group,
                        "outer_vptr_offset":offset,"nested_vptr_offset":offset+8,
                        "window":evidence})
                # Trace the nested +8 vptr stores independently of the outer
                # vptr. A call may only be crossed for ABI-preserved regs;
                # branch boundaries terminate the backward proof.
                def static_reg_before(pc,reg,lower,depth=0):
                    if depth>12:return None
                    for pos in range(pc-4,lower-1,-4):
                        ins=decode_at(pos);m=ins.mnemonic;o=ins.operands
                        if m=="bl" or m=="blr":
                            if reg not in {"x"+str(i) for i in range(19,30)}:return None
                            continue
                        if m=="b" or m.startswith(("b.","cb","tb")) or m in ("br","ret","udf","brk"):return None
                        if reg not in {norm(ins.reg_name(r)) for r in ins.regs_access()[1]}:continue
                        if not o or o[0].type!=ARM64_OP_REG or norm(ins.reg_name(o[0].reg))!=reg:return None
                        if not ins.reg_name(o[0].reg).startswith("x"):return None
                        site={"va":hex(pos),"op":m+" "+ins.op_str}
                        if m in ("adr","adrp") and len(o)==2 and o[1].type==ARM64_OP_IMM:
                            return (o[1].imm+BASE,[site])
                        if m=="mov" and len(o)==2 and o[1].type==ARM64_OP_REG:
                            src=static_reg_before(pos,norm(ins.reg_name(o[1].reg)),lower,depth+1)
                            return (src[0],src[1]+[site]) if src else None
                        if m in ("add","sub") and len(o)==3 and o[1].type==ARM64_OP_REG and o[2].type==ARM64_OP_IMM:
                            src=static_reg_before(pos,norm(ins.reg_name(o[1].reg)),lower,depth+1)
                            if not src:return None
                            delta=o[2].imm << o[2].shift.value
                            return (src[0]+(delta if m=="add" else -delta),src[1]+[site])
                        if m=="ldr" and len(o)==2 and o[1].type==ARM64_OP_MEM and not ins.writeback and not o[1].mem.index:
                            src=static_reg_before(pos,norm(ins.reg_name(o[1].mem.base)),lower,depth+1)
                            if not src:return None
                            addr=src[0]+o[1].mem.disp
                            target=relative(addr)
                            if isinstance(target,int):return (BASE+target,src[1]+[{**site,"relocation":hex(addr)}])
                        return None
                    return None
                nested_stores=[]
                for domain,group,store,call,offset in member_pairs:
                    # Include earlier initialization of the first element
                    # and the next elements of the same array.
                    expected={offset+i*0x168+8:i for i in range(8)}
                    for pc in range(store-0x800,store+0x800,4):
                        ins=decode_at(pc);o=ins.operands
                        if ins.mnemonic not in ("str","stur","stp") or len(o)<2 or o[-1].type!=ARM64_OP_MEM or ins.writeback:continue
                        memop=o[-1].mem
                        if ins.reg_name(memop.base)!="x19" or memop.index:continue
                        for j,operand in enumerate(o[:-1]):
                            r=reg_name(ins,operand);off=memop.disp+8*j
                            if off not in expected or not r or not xreg(r):continue
                            source=static_reg_before(pc,r,store-0x4000)
                            row={"domain":domain,"group":group,"index":expected[off],"offset":off,
                                "site":hex(pc),"register":r,"op":ins.mnemonic+" "+ins.op_str}
                            if source:
                                addr,chain=source;row["vptr"]=hex(addr);row["chain"]=chain
                                target=relative(addr+0x38)
                                if isinstance(target,int):
                                    row["slot_38_target"]=hex(BASE+target)
                                    row["slot_38_prefix"]=window(BASE+target,BASE+target+0x60)
                            nested_stores.append(row)
                selection_proof["nested_message_vptr_stores"]=nested_stores
                resolved_nested=[r for r in nested_stores if "slot_38_target" in r]
                print("REMAKE_NESTED_MESSAGE_VPTR_STORES",json.dumps(nested_stores),flush=True)
                # Preserve uncertainty about the actual vptr on paths that
                # cross a branch or untracked memory load. Select only a
                # unique relocated candidate shared by both caller groups.
                pairs={(r["vptr"],r["slot_38_target"]) for r in resolved_nested}
                candidate=None
                if len(pairs)==1 and {r["group"] for r in resolved_nested}=={"caller_a","caller_b"}:
                    v,t=next(iter(pairs));candidate={"vptr":v,"slot_38_target":t,
                        "stores":len(resolved_nested),"cfg":reachable(int(t,16),int(t,16)+0x400)}
                selection_proof["nested_message_vptr_candidate"]=candidate
                print("REMAKE_NESTED_MESSAGE_VPTR_CANDIDATE",json.dumps(candidate),flush=True)
                # Distinguish repeated constructor stores from the later
                # reverse-order rewrite instead of rejecting both candidates.
                constructor_rows=[r for r in resolved_nested if r["vptr"]=="0x4937f50"]
                rewrite_rows=[r for r in resolved_nested if r["vptr"]=="0x48fc7e8"]
                assert len(constructor_rows)==32 and len(rewrite_rows)==8
                assert {(r["domain"],r["group"],r["index"]) for r in constructor_rows}=={(d,g,i) for d,g,_,_,_ in member_pairs for i in range(8)}
                assert [r["index"] for r in rewrite_rows]==list(range(7,-1,-1))
                assert all(r["group"]=="caller_b" and r["domain"]=="FabricColor" for r in rewrite_rows)
                reset_va=0x00b44264;rewrite_va=0x006f5e38
                assert relative(0x04937f50+0x38)==reset_va-BASE
                assert relative(0x048fc7e8+0x38)==rewrite_va-BASE
                reset_cfg=reachable(reset_va,reset_va+0x400)
                rewrite_cfg=reachable(rewrite_va,rewrite_va+0x400)
                lifecycle={"constructor_store_count":32,"reverse_rewrite_count":8,
                    "constructor_vptr":"0x04937f50","rewrite_vptr":"0x048fc7e8",
                    "constructor_slot38_cfg":reset_cfg,"rewrite_slot38_cfg":rewrite_cfg,
                    "rewrite_neighborhood":window(0x03587380,0x03587440),
                    "cleanup_path_verified":False}
                # Audit the observed cleanup suffix without assuming its
                # first visible instruction is the real function entry.
                cleanup_suffix=reachable(0x03587380,0x03587438)
                cleanup_by_va={int(r["va"],16):r for r in cleanup_suffix["instructions"]}
                assert bl_target(0x0358740c)==0x03ebae78
                assert decode_at(0x03587434).mnemonic=="b"
                cleanup_tail=decode_at(0x03587434).operands[-1].imm+BASE
                assert cleanup_tail==0x03868660
                assert cleanup_by_va[0x03587410]["raw"]=="600641f9"
                assert cleanup_by_va[0x03587418]["raw"]=="080040f9"
                assert cleanup_by_va[0x0358741c]["raw"]=="080540f9"
                assert cleanup_by_va[0x03587420]["raw"]=="00013fd6"
                assert cleanup_by_va[0x03587424]["raw"]=="7f0601f9"
                assert {tuple(edge) for edge in cleanup_suffix["edges"]}>={("0x3587414","0x3587428"),
                    ("0x3587414","0x3587418"),("0x3587420","0x3587424"),("0x3587434",hex(cleanup_tail))}
                cleanup_helper=bl_target(0x0358740c)
                cleanup_proof={"observed_suffix_cfg":cleanup_suffix,
                    "preceding_window":window(0x035872c0,0x03587380),
                    "resource_member_offset":0x208,"virtual_slot":8,
                    "nullable_member_branch":True,"clear_after_virtual_call":True,
                    "helper_target":hex(cleanup_helper),"helper_cfg":reachable(cleanup_helper,cleanup_helper+0x800),
                    "tail_target":hex(cleanup_tail),"tail_cfg":reachable(cleanup_tail,cleanup_tail+0x800),
                    "rewrite_offsets":[r["offset"] for r in rewrite_rows],
                    "full_entry_verified":False,"ownership_verified":False,
                    "cleanup_dynamic_verified":False,"promotion_authorized":False}
                # Establish the full entry candidate from adjacent return
                # and prologue, without claiming caller identity or ownership.
                cleanup_entry=0x03587344
                assert decode_at(cleanup_entry-4).mnemonic=="ret"
                assert raw(cleanup_entry-BASE,4).hex()=="fd7bbea9"
                full_cleanup_cfg=reachable(cleanup_entry,0x03587438)
                assert bl_target(0x0358735c)==0x03407504
                assert {c["site"] for c in full_cleanup_cfg["calls"]}>={"0x358735c","0x358740c","0x3587420"}
                helper_cfg=cleanup_proof["helper_cfg"]
                tail_cfg=cleanup_proof["tail_cfg"]
                assert len(helper_cfg["instructions"])==47 and len(tail_cfg["instructions"])==97
                assert helper_cfg["exits"]==[{"site":"0x3ebaf30","reason":"ret"}]
                assert tail_cfg["exits"]==[{"site":"0x38687f0","reason":"ret"}]
                helper_by_va={int(r["va"],16):r for r in helper_cfg["instructions"]}
                tail_by_va={int(r["va"],16):r for r in tail_cfg["instructions"]}
                # Use exact original instruction bytes for the two resource
                # pointer load/clear sequences and manager/fallback dispatch.
                expected_helper={0x03ebae98:"082040f9",0x03ebaeac:"142100d1",
                    0x03ebaedc:"7f2200f9",0x03ebaee0:"7f3a00b9",
                    0x03ebaee4:"741a40f9",0x03ebaf1c:"7f1a00f9",0x03ebaf20:"7f2a00b9"}
                assert all(helper_by_va[va]["raw"]==v for va,v in expected_helper.items())
                assert all(bl_target(va)==0x038cb610 for va in (0x03ebaeb8,0x03ebaef8))
                assert all(bl_target(va)==0x00347910 for va in (0x03ebaed8,0x03ebaf18))
                assert tail_by_va[0x03868794]["raw"]=="686240b9"
                assert tail_by_va[0x03868798]["raw"]=="08050051"
                assert tail_by_va[0x0386879c]["raw"]=="686200b9"
                assert tail_by_va[0x03868790]["raw"]=="3f7d00a9"
                cleanup_deep={"entry_candidate":hex(cleanup_entry),"entry_cfg":full_cleanup_cfg,
                    "entry_predecessor_ret":True,"first_helper_target":hex(bl_target(0x0358735c)),
                    "first_helper_cfg":reachable(0x03407504,0x03407d04),
                    "manager_lookup_target":"0x38cb610","manager_lookup_cfg":reachable(0x038cb610,0x038cbe10),
                    "fallback_target":"0x347910","fallback_cfg":reachable(0x00347910,0x00348110),
                    "tail_first_helper_cfg":reachable(0x03868800,0x03869000),
                    "helper_pointer_clear_offsets":[0x40,0x30],"helper_adjacent_clear_offsets":[0x38,0x28],
                    "first_pointer_argument_delta":-8,"second_pointer_argument_delta":0,
                    "tail_list_count_offset":0x60,"tail_list_member_offset":0x50,
                    "caller_identity_verified":False,"ownership_verified":False,
                    "cleanup_dynamic_verified":False,"promotion_authorized":False}
                # Isolated original helper execution. Resource manager lookup
                # and release endpoints remain explicit fixture boundaries.
                from unicorn.arm64_const import UC_ARM64_REG_X1
                ce=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
                cleanup_pages=set()
                def cleanup_map(va):
                    page=va&~4095
                    if page not in cleanup_pages:
                        ce.mem_map(page,4096,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                        ce.mem_write(page,raw(page-BASE,4096))
                        cleanup_pages.add(page)
                for ins in helper_cfg["instructions"]:cleanup_map(int(ins["va"],16))
                lookup_boundary=0x038cb610;fallback_boundary=0x00347910
                for va in (lookup_boundary,fallback_boundary):cleanup_map(va)
                fixture=0x7a000000;ce.mem_map(fixture,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                obj=fixture+0x1000;manager_cell=fixture+0x2000;manager=fixture+0x2100
                found=fixture+0x2200;vt=fixture+0x2300;release_boundary=fixture+0x2400
                first_resource=fixture+0x3008;second_resource=fixture+0x4000
                end_pc=fixture+0x5000;cleanup_sp=fixture+0xf000
                manager_got=got_at(0x03ebae8c,0x03ebae94)
                cleanup_map(manager_got)
                def cptr(addr,value):ce.mem_write(addr,struct.pack("<Q",value))
                cptr(manager_got,manager_cell);cptr(found,vt);cptr(vt+0x38,release_boundary)
                trace=[];mode=["absent"]
                def cleanup_boundary(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1)
                    if addr==lookup_boundary:
                        assert x0==manager
                        trace.append(("lookup",x1))
                        uc.reg_write(UC_ARM64_REG_X0,found if mode[0]=="hit" else 0)
                    elif addr==fallback_boundary:
                        trace.append(("fallback",x0))
                    else:
                        assert addr==release_boundary and x0==found
                        trace.append(("virtual_release",x1))
                    uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                for va in (lookup_boundary,fallback_boundary,release_boundary):
                    ce.hook_add(unicorn.UC_HOOK_CODE,cleanup_boundary,begin=va,end=va)
                cleanup_cases=[]
                for manager_mode in ("absent","miss","hit"):
                    mode[0]=manager_mode
                    cptr(manager_cell,0 if manager_mode=="absent" else manager)
                    for has_first in (False,True):
                        for has_second in (False,True):
                            initial=bytearray([0xa5])*0x60
                            struct.pack_into("<Q",initial,0x40,first_resource if has_first else 0)
                            struct.pack_into("<Q",initial,0x30,second_resource if has_second else 0)
                            ce.mem_write(obj-8,b"\xa5"*8+bytes(initial)+b"\xa5"*8)
                            trace.clear()
                            ce.reg_write(UC_ARM64_REG_X0,obj)
                            ce.reg_write(UC_ARM64_REG_SP,cleanup_sp)
                            ce.reg_write(UC_ARM64_REG_X30,end_pc)
                            ce.emu_start(cleanup_helper,end_pc,count=2048)
                            assert ce.reg_read(UC_ARM64_REG_PC)==end_pc and ce.reg_read(UC_ARM64_REG_SP)==cleanup_sp
                            expected=bytearray(initial)
                            struct.pack_into("<QQ",expected,8,0xffffffff,0xffffffff)
                            struct.pack_into("<I",expected,0x1c,0)
                            args=[]
                            if has_first:
                                struct.pack_into("<Q",expected,0x40,0);struct.pack_into("<I",expected,0x38,0)
                                args.append(first_resource-8)
                            if has_second:
                                struct.pack_into("<Q",expected,0x30,0);struct.pack_into("<I",expected,0x28,0)
                                args.append(second_resource)
                            expected_trace=[]
                            for arg in args:
                                if manager_mode=="absent":expected_trace.append(("fallback",arg))
                                else:
                                    expected_trace.append(("lookup",arg))
                                    if manager_mode=="hit":expected_trace.append(("virtual_release",arg))
                            assert trace==expected_trace,(manager_mode,has_first,has_second,trace,expected_trace)
                            assert bytes(ce.mem_read(obj-8,0x70))==b"\xa5"*8+bytes(expected)+b"\xa5"*8
                            cleanup_cases.append({"manager_mode":manager_mode,"first_resource":has_first,
                                "second_resource":has_second,"trace":[[k,hex(v)] for k,v in trace],
                                "full_object_and_guards_verified":True})
                assert len(cleanup_cases)==12
                helper_dynamic={"cases":len(cleanup_cases),"original_helper_executed":True,
                    "manager_lookup_fixture":True,"release_fixture":True,"fallback_fixture":True,
                    "records":cleanup_cases,"actual_release_verified":False,
                    "production_object_lifetime_verified":False,"promotion_authorized":False}
                # Execute native manager lookup on the global-list path.
                # TLS/cache selection, lock imports and virtual match semantics
                # are distinct boundaries; do not claim native heap ownership.
                me=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
                mpages=set()
                def mmap_orig(va):
                    page=va&~4095
                    if page not in mpages:
                        me.mem_map(page,4096,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                        me.mem_write(page,raw(page-BASE,4096))
                        mpages.add(page)
                manager_cfg=cleanup_deep["manager_lookup_cfg"]
                assert len(manager_cfg["instructions"])==263
                for ins in manager_cfg["instructions"]:mmap_orig(int(ins["va"],16))
                lock_enter=0x04003880;lock_exit=0x040038c0
                for va in (lock_enter,lock_exit):mmap_orig(va)
                tls_got=got_at(0x038cb62c,0x038cb634)
                mmap_orig(tls_got)
                def materialized(va,add_va):
                    w,q=(struct.unpack("<I",raw(v-BASE,4))[0] for v in (va,add_va))
                    return BASE+adrp_target(w,va-BASE)+add_imm(q)["imm"]
                list_a=materialized(0x038cb6e0,0x038cb6e4)
                list_b=materialized(0x038cb79c,0x038cb7a0)
                lock_obj=materialized(0x038cb6cc,0x038cb6d0)
                assert (list_a,list_b,lock_obj)==(0x05ae7550,0x05ae7580,0x05ae75e0)
                global_page=list_a&~4095
                assert all(global_page<=v<global_page+4096 for v in (list_b,lock_obj))
                me.mem_map(global_page,4096,UC_PROT_READ|UC_PROT_WRITE)
                mf=0x7b000000;me.mem_map(mf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                tls_cell=mf+0x100;ma=mf+0x1000;mb=mf+0x2000;mc=mf+0x3000
                mvt=mf+0x4000;match_stub=mf+0x5000
                arr_a=mf+0x6000;arr_b=mf+0x6100
                request=mf+0x7000;retpc=mf+0x8000;msp=mf+0xf000
                def mptr(addr,value):me.mem_write(addr,struct.pack("<Q",value))
                def mu32(addr,value):me.mem_write(addr,struct.pack("<I",value))
                mptr(tls_got,tls_cell);mptr(tls_cell,0)
                mptr(mvt+0x88,match_stub)
                for candidate_obj in (ma,mb,mc):
                    mptr(candidate_obj,mvt);mptr(candidate_obj+0x50,candidate_obj+0x48)
                matched=set();mtrace=[]
                joined_matches={};joined_match_args=[];joined_mode=[False]
                def manager_boundary(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0)
                    if addr==match_stub:
                        arg=uc.reg_read(UC_ARM64_REG_X1)
                        assert x0 in (ma,mb,mc)
                        if joined_mode[0]:
                            assert arg in joined_matches
                            joined_match_args.append((x0,arg))
                            hit=x0 in joined_matches[arg]
                        else:
                            assert arg==request
                            hit=x0 in matched
                        mtrace.append(("match",x0))
                        uc.reg_write(UC_ARM64_REG_X0,int(hit))
                    else:
                        assert addr in (lock_enter,lock_exit) and x0==lock_obj
                        mtrace.append(("lock" if addr==lock_enter else "unlock",x0))
                    uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                for va in (lock_enter,lock_exit,match_stub):
                    me.hook_add(unicorn.UC_HOOK_CODE,manager_boundary,begin=va,end=va)
                manager_cases=[]
                scenarios=[
                    ("empty",(),(),(),0,()),
                    ("first_hit",(ma,),(),(ma,),ma,(ma,)),
                    ("second_hit",(),(mb,),(mb,),mb,(mb,)),
                    ("first_precedes_second",(ma,),(mb,),(ma,mb),ma,(ma,)),
                    ("first_miss_second_hit",(ma,),(mb,),(mb,),mb,(ma,mb)),
                    ("all_miss",(ma,),(mb,),(),0,(ma,mb)),
                    ("second_candidate_in_first",(ma,mc),(mb,),(mc,),mc,(ma,mc)),
                    ("second_candidate_in_second",(),(ma,mc),(mc,),mc,(ma,mc))]
                for name,aa,bb,hits,want,visits in scenarios:
                    matched.clear();matched.update(hits);mtrace.clear()
                    for hdr,arr,vals in ((list_a,arr_a,aa),(list_b,arr_b,bb)):
                        mu32(hdr,len(vals));mptr(hdr+8,arr)
                        for j,value in enumerate(vals):mptr(arr+j*8,value)
                    me.reg_write(UC_ARM64_REG_X0,0);me.reg_write(UC_ARM64_REG_X1,request)
                    me.reg_write(UC_ARM64_REG_SP,msp);me.reg_write(UC_ARM64_REG_X30,retpc)
                    me.emu_start(lookup_boundary,retpc,count=4096)
                    assert me.reg_read(UC_ARM64_REG_PC)==retpc and me.reg_read(UC_ARM64_REG_SP)==msp
                    assert me.reg_read(UC_ARM64_REG_X0)==want,(name,hex(me.reg_read(UC_ARM64_REG_X0)),hex(want))
                    assert mtrace==[("lock",lock_obj)]+[("match",v) for v in visits]+[("unlock",lock_obj)],(name,mtrace)
                    manager_cases.append({"case":name,"returned":hex(want),"trace":[[k,hex(v)] for k,v in mtrace]})
                assert len(manager_cases)==8
                manager_dynamic={"cases":len(manager_cases),"native_manager_lookup_executed":True,
                    "global_list_order_verified":True,"empty_and_miss_verified":True,
                    "lock_import_fixture":True,"virtual_match_fixture":True,"tls_cache_path_verified":False,
                    "child_list_path_verified":False,"ownership_verified":False,"promotion_authorized":False,
                    "records":manager_cases}
                # Replay original child traversal using intrusive-list fixtures.
                # Match decisions remain an explicit virtual-function boundary.
                def child_links(parent,children,delta):
                    assert delta in (0x20,0x30)
                    sentinel=parent+0x48
                    mu32(parent+0x5c,delta)
                    mptr(parent+0x50,children[0]+delta if children else sentinel)
                    for j,child in enumerate(children):
                        nxt=children[j+1]+delta if j+1<len(children) else sentinel
                        mptr(child+delta+8,nxt)
                child_cases=[]
                child_scenarios=[
                    ("first_parent_child",(ma,),(),((ma,(mb,),0x20),),(ma,mb),mb,(ma,mb,mb)),
                    ("second_parent_child",(),(ma,),((ma,(mb,),0x30),),(ma,mb),mb,(ma,mb,mb)),
                    ("first_child_miss",(ma,),(),((ma,(mb,),0x30),),(ma,),ma,(ma,mb)),
                    ("second_child_miss",(),(ma,),((ma,(mb,),0x20),),(ma,),ma,(ma,mb)),
                    ("first_sibling_hit",(ma,),(),((ma,(mb,mc),0x20),),(ma,mc),mc,(ma,mb,mc,mc)),
                    ("second_sibling_hit",(),(ma,),((ma,(mb,mc),0x30),),(ma,mc),mc,(ma,mb,mc,mc)),
                    ("nested_first",(ma,),(),((ma,(mb,),0x20),(mb,(mc,),0x30)),(ma,mb,mc),mc,(ma,mb,mb,mc,mc)),
                    ("nested_second",(),(ma,),((ma,(mb,),0x30),(mb,(mc,),0x20)),(ma,mb,mc),mc,(ma,mb,mb,mc,mc)),
                    ("root_rejected_no_descent",(ma,),(mc,),((ma,(mb,),0x20),),(mb,mc),mc,(ma,mc)),
                    ("first_matching_sibling",(ma,),(),((ma,(mb,mc),0x30),),(ma,mb,mc),mb,(ma,mb,mb))]
                for name,aa,bb,links,hits,want,visits in child_scenarios:
                    matched.clear();matched.update(hits);mtrace.clear()
                    for candidate_obj in (ma,mb,mc):
                        me.mem_write(candidate_obj,bytes(0x100))
                        mptr(candidate_obj,mvt);mptr(candidate_obj+0x50,candidate_obj+0x48)
                    for parent,children,delta in links:child_links(parent,children,delta)
                    for hdr,arr,vals in ((list_a,arr_a,aa),(list_b,arr_b,bb)):
                        mu32(hdr,len(vals));mptr(hdr+8,arr)
                        for j,value in enumerate(vals):mptr(arr+j*8,value)
                    snapshots={v:bytes(me.mem_read(v,0x100)) for v in (ma,mb,mc)}
                    me.reg_write(UC_ARM64_REG_X0,0);me.reg_write(UC_ARM64_REG_X1,request)
                    me.reg_write(UC_ARM64_REG_SP,msp);me.reg_write(UC_ARM64_REG_X30,retpc)
                    me.emu_start(lookup_boundary,retpc,count=4096)
                    assert me.reg_read(UC_ARM64_REG_PC)==retpc and me.reg_read(UC_ARM64_REG_SP)==msp
                    assert me.reg_read(UC_ARM64_REG_X0)==want,(name,hex(me.reg_read(UC_ARM64_REG_X0)),hex(want))
                    assert mtrace==[("lock",lock_obj)]+[("match",v) for v in visits]+[("unlock",lock_obj)],(name,mtrace)
                    assert all(bytes(me.mem_read(v,0x100))==b for v,b in snapshots.items()),name
                    child_cases.append({"case":name,"returned":hex(want),"link_offsets":[d for _,_,d in links],
                        "trace":[[k,hex(v)] for k,v in mtrace],"candidate_memory_unchanged":True})
                assert len(child_cases)==10
                child_dynamic={"cases":len(child_cases),"native_child_traversal_executed":True,
                    "both_global_lists_covered":True,"sentinel_termination_verified":True,
                    "nested_depth_two_verified":True,"sibling_order_verified":True,
                    "candidate_memory_unchanged":True,"virtual_match_fixture":True,"lock_import_fixture":True,
                    "tls_cache_path_verified":False,"ownership_verified":False,"promotion_authorized":False,
                    "records":child_cases}
                # Exercise the original cache path, including real exclusive
                # loads/stores. Thread-context lookup remains an import fixture.
                tls_lookup=0x040033a0;mmap_orig(tls_lookup)
                tls_root=mf+0x9000;tls_context=mf+0xa000
                tls_id=7;tls_available=[True];atomic_trace=[]
                mptr(tls_cell,tls_root);mu32(tls_root+0x68,tls_id)
                def thread_context_boundary(uc,addr,size,user):
                    assert uc.reg_read(UC_ARM64_REG_X0)==tls_id
                    mtrace.append(("thread_context",tls_id))
                    uc.reg_write(UC_ARM64_REG_X0,tls_context if tls_available[0] else 0)
                    uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                def atomic_site(uc,addr,size,user):
                    atomic_trace.append(addr)
                me.hook_add(unicorn.UC_HOOK_CODE,thread_context_boundary,begin=tls_lookup,end=tls_lookup)
                for va in (0x038cb654,0x038cb65c,0x038cb680,0x038cb688):
                    me.hook_add(unicorn.UC_HOOK_CODE,atomic_site,begin=va,end=va)
                tls_cases=[]
                tls_scenarios=[
                    ("cache_hit",True,ma,mb,(mc,),(),(ma,mb,mc),ma,ma,(("match",ma),)),
                    ("cache_miss_alternate_hit",True,ma,mb,(mc,),(),(mb,mc),mb,mb,(("match",ma),("match",mb))),
                    ("empty_cache_alternate_hit",True,0,mb,(mc,),(),(mb,mc),mb,mb,(("match",mb),)),
                    ("empty_cache_global_hit",True,0,0,(mc,),(),(mc,),mc,mc,(("lock",lock_obj),("match",mc),("unlock",lock_obj))),
                    ("cache_miss_global_hit",True,ma,0,(mc,),(),(mc,),mc,mc,(("match",ma),("lock",lock_obj),("match",mc),("unlock",lock_obj))),
                    ("cache_miss_all_miss",True,ma,0,(mc,),(),(),0,ma,(("match",ma),("lock",lock_obj),("match",mc),("unlock",lock_obj))),
                    ("context_unavailable",False,0,0,(),(mb,),(mb,),mb,0,(("lock",lock_obj),("match",mb),("unlock",lock_obj)))]
                for name,available,cache,alternate,aa,bb,hits,want,want_cache,events in tls_scenarios:
                    tls_available[0]=available
                    matched.clear();matched.update(hits);mtrace.clear();atomic_trace.clear()
                    for candidate_obj in (ma,mb,mc):
                        me.mem_write(candidate_obj,bytes(0x100))
                        mptr(candidate_obj,mvt);mptr(candidate_obj+0x50,candidate_obj+0x48)
                    me.mem_write(tls_context-8,bytes([0xa5])*0xd0)
                    mptr(tls_context+0xa8,alternate);mptr(tls_context+0xb0,cache)
                    expected_context=bytearray(me.mem_read(tls_context-8,0xd0))
                    struct.pack_into("<Q",expected_context,8+0xb0,want_cache)
                    for hdr,arr,vals in ((list_a,arr_a,aa),(list_b,arr_b,bb)):
                        mu32(hdr,len(vals));mptr(hdr+8,arr)
                        for j,value in enumerate(vals):mptr(arr+j*8,value)
                    me.reg_write(UC_ARM64_REG_X0,0);me.reg_write(UC_ARM64_REG_X1,request)
                    me.reg_write(UC_ARM64_REG_SP,msp);me.reg_write(UC_ARM64_REG_X30,retpc)
                    me.emu_start(lookup_boundary,retpc,count=4096)
                    assert me.reg_read(UC_ARM64_REG_PC)==retpc and me.reg_read(UC_ARM64_REG_SP)==msp
                    assert me.reg_read(UC_ARM64_REG_X0)==want,(name,hex(me.reg_read(UC_ARM64_REG_X0)),hex(want))
                    assert mtrace==[("thread_context",tls_id)]+list(events),(name,mtrace)
                    assert bytes(me.mem_read(tls_context-8,0xd0))==bytes(expected_context),name
                    if available:
                        assert set(atomic_trace)=={0x038cb654,0x038cb65c,0x038cb680,0x038cb688},(name,atomic_trace)
                    else:assert not atomic_trace
                    tls_cases.append({"case":name,"returned":hex(want),"cache_after":hex(want_cache),
                        "atomic_sites":[hex(v) for v in atomic_trace],"trace":[[k,hex(v)] for k,v in mtrace]})
                assert len(tls_cases)==7
                tls_dynamic={"cases":len(tls_cases),"native_cache_path_executed":True,
                    "exclusive_load_store_executed":True,"cache_pointer_update_verified":True,
                    "cache_low_bit_cleared_on_return":True,"thread_context_import_fixture":True,
                    "virtual_match_fixture":True,"lock_import_fixture":True,
                    "concurrent_contention_verified":False,"ownership_verified":False,
                    "promotion_authorized":False,"records":tls_cases}
                selection_proof["native_manager_tls_dynamic_proof"]=tls_dynamic
                print("REMAKE_MANAGER_TLS_DYNAMIC_PROOF",json.dumps(tls_dynamic),flush=True)
                mptr(tls_cell,0)
                # Join real cleanup and real manager lookup in one emulator.
                # Only final release, lock imports and virtual matching remain
                # explicit fixtures. No hook is installed at lookup_boundary.
                for ins in helper_cfg["instructions"]:mmap_orig(int(ins["va"],16))
                mmap_orig(manager_got);mmap_orig(fallback_boundary)
                fallback_import=0x04003e30;mmap_orig(fallback_import)
                fallback_receiver=materialized(0x00347918,0x0034791c)
                assert fallback_receiver==0x04c61c58
                fallback_entries=[]
                joined_obj=mf+0xb000;joined_manager_cell=mf+0xc000
                joined_manager=mf+0xc100;joined_release=mf+0xd000
                arg_a=request;arg_b=request+0x100
                mptr(manager_got,joined_manager_cell)
                mptr(mvt+0x38,joined_release)
                def joined_release_boundary(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1)
                    if addr==fallback_import:
                        assert x0==fallback_receiver and x1 in (arg_a,arg_b)
                        mtrace.append(("fallback",x1))
                    else:
                        assert addr==joined_release and x0 in (ma,mb,mc)
                        assert x1 in joined_matches and x0 in joined_matches[x1]
                        mtrace.append(("release",x1))
                    uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                for va in (fallback_import,joined_release):
                    me.hook_add(unicorn.UC_HOOK_CODE,joined_release_boundary,begin=va,end=va)
                def fallback_entry_site(uc,addr,size,user):
                    fallback_entries.append(uc.reg_read(UC_ARM64_REG_X0))
                me.hook_add(unicorn.UC_HOOK_CODE,fallback_entry_site,begin=fallback_boundary,end=fallback_boundary)
                joined_calls=[]
                def joined_lookup_site(uc,addr,size,user):
                    assert uc.reg_read(UC_ARM64_REG_X0)==joined_manager
                    joined_calls.append(uc.reg_read(UC_ARM64_REG_X1))
                me.hook_add(unicorn.UC_HOOK_CODE,joined_lookup_site,begin=lookup_boundary,end=lookup_boundary)
                joined_cases=[]
                joined_mode[0]=True
                for present in (False,True):
                    mptr(joined_manager_cell,joined_manager if present else 0)
                    for first in (False,True):
                        for second in (False,True):
                            for hit_a,hit_b in ((False,False),(True,False),(False,True),(True,True)) if present else ((False,False),):
                                for v in (ma,mb,mc):
                                    me.mem_write(v,bytes(0x100))
                                    mptr(v,mvt);mptr(v+0x50,v+0x48)
                                mu32(list_a,1);mptr(list_a+8,arr_a);mptr(arr_a,ma)
                                mu32(list_b,1);mptr(list_b+8,arr_b);mptr(arr_b,mb)
                                joined_matches.clear()
                                joined_matches.update({arg_a:{ma} if hit_a else set(),arg_b:{mb} if hit_b else set()})
                                mtrace.clear();joined_calls.clear();joined_match_args.clear();fallback_entries.clear()
                                initial=bytearray([0xa5])*0x60
                                struct.pack_into("<Q",initial,0x40,arg_a+8 if first else 0)
                                struct.pack_into("<Q",initial,0x30,arg_b if second else 0)
                                me.mem_write(joined_obj-8,bytes([0xa5])*8+bytes(initial)+bytes([0xa5])*8)
                                me.reg_write(UC_ARM64_REG_X0,joined_obj);me.reg_write(UC_ARM64_REG_SP,msp)
                                me.reg_write(UC_ARM64_REG_X30,retpc)
                                me.emu_start(cleanup_helper,retpc,count=8192)
                                assert me.reg_read(UC_ARM64_REG_PC)==retpc and me.reg_read(UC_ARM64_REG_SP)==msp
                                expected=bytearray(initial)
                                struct.pack_into("<QQ",expected,8,0xffffffff,0xffffffff)
                                struct.pack_into("<I",expected,0x1c,0)
                                args=[]
                                if first:
                                    struct.pack_into("<Q",expected,0x40,0);struct.pack_into("<I",expected,0x38,0)
                                    args.append(arg_a)
                                if second:
                                    struct.pack_into("<Q",expected,0x30,0);struct.pack_into("<I",expected,0x28,0)
                                    args.append(arg_b)
                                want_trace=[];want_match_args=[]
                                for arg in args:
                                    if not present:want_trace.append(("fallback",arg));continue
                                    want_trace.append(("lock",lock_obj))
                                    for v in (ma,mb):
                                        want_trace.append(("match",v));want_match_args.append((v,arg))
                                        if v in joined_matches[arg]:break
                                    want_trace.append(("unlock",lock_obj))
                                    if joined_matches[arg]:want_trace.append(("release",arg))
                                assert joined_calls==(args if present else []),(present,args,joined_calls)
                                assert fallback_entries==([] if present else args),(present,args,fallback_entries)
                                assert mtrace==want_trace and joined_match_args==want_match_args,(args,mtrace,want_trace)
                                assert bytes(me.mem_read(joined_obj-8,0x70))==bytes([0xa5])*8+bytes(expected)+bytes([0xa5])*8
                                joined_cases.append({"manager_present":present,"first_resource":first,"second_resource":second,
                                    "first_match":hit_a,"second_match":hit_b,"native_lookup_calls":len(joined_calls),"native_fallback_wrapper_calls":len(fallback_entries),
                                    "trace":[[k,hex(v)] for k,v in mtrace],"object_and_guards_verified":True})
                joined_mode[0]=False
                assert len(joined_cases)==20
                joined_dynamic={"cases":len(joined_cases),"native_cleanup_and_lookup_same_execution":True,
                    "manager_lookup_adapter_calls":0,"native_manager_lookup_calls":sum(r["native_lookup_calls"] for r in joined_cases),
                    "virtual_match_fixture":True,"release_fixture":True,"fallback_fixture":False,"fallback_import_fixture":True,"lock_import_fixture":True,
                    "native_fallback_wrapper_calls":sum(r["native_fallback_wrapper_calls"] for r in joined_cases),
                    "production_object_lifetime_verified":False,"ownership_verified":False,"promotion_authorized":False,"records":joined_cases}
                assert joined_dynamic["native_fallback_wrapper_calls"]==4
                # Candidate inventory, not vtable identity proof: require
                # a plausible primary Itanium header and both executable slots.
                code_targets={slot:BASE+r["addend"] for slot,r in rel.items()
                    if r.get("symbol")==0 and r.get("type") in ("RELR",1027)
                    and isinstance(r.get("addend"),int) and start<=r["addend"]<start+len(code)}
                slot_pairs=[]
                for ap in sorted(code_targets):
                    if not all(ap+i*8 in code_targets for i in range(18)):continue
                    try:
                        if raw(ap-16,8)!=bytes(8):continue
                        rtti=relative(BASE+ap-8)
                        if rtti is None and raw(ap-8,8)!=bytes(8):continue
                    except ValueError:continue
                    slot_pairs.append({"address_point":hex(BASE+ap),"release_target":hex(code_targets[ap+0x38]),
                        "match_target":hex(code_targets[ap+0x88]),"rtti":hex(BASE+rtti) if isinstance(rtti,int) else None})
                pair_groups=defaultdict(list)
                for row in slot_pairs:pair_groups[(row["release_target"],row["match_target"])].append(row["address_point"])
                pair_inventory={"address_points":len(slot_pairs),"distinct_slot_pairs":len(pair_groups),
                    "candidate_filter":"zero offset-to-top, null or relocated RTTI, 18 contiguous executable relocations",
                    "candidate_filter_complete":False,"receiver_identity_verified":False,"ownership_verified":False,
                    "candidates":slot_pairs,"promotion_authorized":False}
                # A zero raw word is not a zero Itanium header when a
                # relocation replaces it at load time. Exclude interior slots
                # whose preceding words are themselves relocated code pointers.
                refined_pairs=[]
                rejected_headers=[]
                for row in slot_pairs:
                    ap=int(row["address_point"],16)-BASE
                    if ap-16 in rel or ap-8 in code_targets:
                        rejected_headers.append(row["address_point"]);continue
                    refined_pairs.append(row)
                refined_groups=defaultdict(list)
                for row in refined_pairs:
                    refined_groups[(row["release_target"],row["match_target"])].append(row["address_point"])
                assert len(refined_pairs)+len(rejected_headers)==len(slot_pairs)
                # Find exact ADR/ADRP materializations of both manager lists
                # and their adjacent lock. Keep original windows, without
                # assuming that nearby stores prove a registration routine.
                global_targets={list_a-BASE:"list_a",list_b-BASE:"list_b",lock_obj-BASE:"lock"}
                global_pages={v&~4095 for v in global_targets}
                global_refs=[];seen_refs=set()
                def add_global_ref(kind,pc,site,target):
                    key=(kind,pc,site,target)
                    if key in seen_refs:return
                    seen_refs.add(key)
                    global_refs.append({"kind":kind,"role":global_targets[target],
                        "site":hx(site),"materialization":hx(pc),"target":hx(target),
                        "window":window(BASE+max(start,pc-16),BASE+min(start+len(code),site+80))})
                for j,(word,) in enumerate(struct.iter_unpack("<I",code)):
                    pc=start+j*4
                    adr=adr_target(word,pc)
                    if adr in global_targets:add_global_ref("adr",pc,pc,adr)
                    page=adrp_target(word,pc)
                    if page not in global_pages:continue
                    rd=word&31
                    for step in range(1,13):
                        off=(j+step)*4
                        if off+4>len(code):break
                        q=struct.unpack_from("<I",code,off)[0]
                        if q&0x7c000000==0x14000000 or q&0xfffffc1f in (0xd61f0000,0xd63f0000,0xd65f0000):break
                        if q&0x9f000000==0x90000000 and q&31==rd:break
                        if (q>>5)&31!=rd:continue
                        ai=add_imm(q)
                        if ai and page+ai["imm"] in global_targets:
                            add_global_ref("adrp_add",pc,pc+step*4,page+ai["imm"])
                        if q&0xffc00000 in (0xf9400000,0xf9000000,0xb9400000,0xb9000000):
                            scale=8 if q>>30==3 else 4
                            target=page+((q>>10)&4095)*scale
                            if target in global_targets:
                                add_global_ref("adrp_memory",pc,pc+step*4,target)
                        if q&31==rd:break
                assert any(r["site"]=="0x038CB6E4" and r["role"]=="list_a" for r in global_refs)
                assert any(r["site"]=="0x038CB7A0" and r["role"]=="list_b" for r in global_refs)
                assert any(r["site"]=="0x038CB6D0" and r["role"]=="lock" for r in global_refs)
                global_counts={role:sum(r["role"]==role for r in global_refs) for role in global_targets.values()}
                resource_type_proof={"initial_address_points":len(slot_pairs),"refined_address_points":len(refined_pairs),
                    "rejected_interior_header_candidates":len(rejected_headers),"refined_distinct_slot_pairs":len(refined_groups),
                    "global_reference_counts":global_counts,"global_references":global_refs,
                    "refined_candidates":refined_pairs,"receiver_identity_verified":False,
                    "registration_write_verified":False,"ownership_verified":False,"promotion_authorized":False}
                # Recover the exact append suffix, separately from the
                # unresolved allocation/construction and registration entry.
                append_entry=0x038cb5b0;append_end=0x038cb5dc
                append_cfg=reachable(append_entry,append_end)
                assert bl_target(0x038cb5ac)==0x038c6ffc
                assert len(append_cfg["instructions"])==11
                assert append_cfg["exits"] and all(e.get("target")==hex(append_end) for e in append_cfg["exits"])
                assert decode_at(0x038cb5cc).op_str=="x0, [x10, x9, lsl #3]"
                assert decode_at(0x038cb5d8).op_str=="w9, [x8]"
                for ins in append_cfg["instructions"]:mmap_orig(int(ins["va"],16))
                append_cases=[]
                for capacity in range(5):
                    for count in range(capacity+1):
                        original_array=struct.pack("<6Q",*[0x11110000+i for i in range(6)])
                        me.mem_write(arr_a-8,bytes([0xa5])*8+original_array+bytes([0xa5])*8)
                        me.mem_write(list_a,struct.pack("<IIQ",count,capacity,arr_a))
                        before_header=bytes(me.mem_read(list_a,16))
                        expected_array=bytearray(original_array)
                        expected_count=count
                        if count<capacity:
                            struct.pack_into("<Q",expected_array,count*8,ma)
                            expected_count+=1
                        me.reg_write(UC_ARM64_REG_X0,ma)
                        me.reg_write(UC_ARM64_REG_SP,msp)
                        me.emu_start(append_entry,append_end,count=64)
                        assert me.reg_read(UC_ARM64_REG_PC)==append_end
                        assert bytes(me.mem_read(list_a,16))==struct.pack("<IIQ",expected_count,capacity,arr_a)
                        assert bytes(me.mem_read(arr_a-8,64))==bytes([0xa5])*8+bytes(expected_array)+bytes([0xa5])*8
                        append_cases.append({"count_before":count,"capacity":capacity,"count_after":expected_count,
                            "object_appended":count<capacity,"header_and_guards_verified":True})
                assert len(append_cases)==15
                constructor_target=bl_target(0x038cb5ac)
                constructor_cfg=reachable(constructor_target,constructor_target+0x1000)
                registration_proof={"append_cfg":append_cfg,"append_cases":append_cases,
                    "native_append_suffix_executed":True,"capacity_checked":True,
                    "candidate_constructor_target":hex(constructor_target),"candidate_constructor_cfg":constructor_cfg,
                    "registration_entry_window":window(0x038cb480,0x038cb610),
                    "unregister_window":window(0x038ca900,0x038cab00),
                    "global_init_window":window(0x038cbb00,0x038cbc10),
                    "full_registration_entry_verified":False,"registered_object_vptr_verified":False,
                    "ownership_verified":False,"promotion_authorized":False}
                # The registered pointer is the constructor return value.
                # Recover the exact derived address point, not a guessed
                # vtable from the global candidate inventory.
                derived_vptr=materialized(0x038c703c,0x038c7040)
                assert derived_vptr==0x04b64448
                assert bl_target(0x038c7038)==0x038ca450
                assert decode_at(0x038c7048).op_str=="x8, [x19]"
                assert decode_at(0x038c7120).op_str=="x0, x19"
                derived_slots={}
                for off in range(0,0x90,8):
                    value=relative(derived_vptr+off)
                    assert isinstance(value,int),(hex(derived_vptr),off)
                    derived_slots[hex(off)]=hex(BASE+value)
                match_va=int(derived_slots["0x88"],16)
                release_va=int(derived_slots["0x38"],16)
                derived_proof={"registration_constructor":hex(constructor_target),
                    "base_constructor":"0x38ca450","derived_vptr":hex(derived_vptr),
                    "derived_vptr_store":"0x38c7048","return_site":"0x38c7120",
                    "registration_store":"0x38cb5cc","slots":derived_slots,
                    "match_cfg":reachable(match_va,match_va+0x1000),
                    "release_cfg":reachable(release_va,release_va+0x1000),
                    "base_constructor_cfg":reachable(0x038ca450,0x038cb450),
                    "primary_registration_static_link":True,
                    "all_production_resource_types_verified":False,
                    "ownership_verified":False,"promotion_authorized":False}
                # Independent execution of the derived constructor with
                # explicitly modeled base constructor. Also exercise the
                # real early return without invoking any modeled endpoint.
                de=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
                dpages=set()
                def dmap(va):
                    page=va&~4095
                    if page not in dpages:
                        de.mem_map(page,4096,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                        de.mem_write(page,raw(page-BASE,4096))
                        dpages.add(page)
                for ins in constructor_cfg["instructions"]:dmap(int(ins["va"],16))
                for v in (0x038ca450,lock_enter,lock_exit):dmap(v)
                df=0x7c000000;de.mem_map(df,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                dobj=df+0x1000;dexternal=df+0x3000;dstop=df+0x5000;dsp=df+0xf000
                from unicorn.arm64_const import UC_ARM64_REG_X2,UC_ARM64_REG_X3
                dtrace=[];dmode=[0,0]
                def dptr(a,v):de.mem_write(a,struct.pack("<Q",v))
                def du32(a,v):de.mem_write(a,struct.pack("<I",v))
                def dread(a):return struct.unpack("<Q",bytes(de.mem_read(a,8)))[0]
                def ctor_boundary(uc,addr,size,user):
                    a0=uc.reg_read(UC_ARM64_REG_X0)
                    if addr==0x038ca450:
                        assert a0==dobj
                        assert uc.reg_read(UC_ARM64_REG_X3)==dobj
                        dtrace.append("base_constructor")
                        dptr(dobj+0x30,dexternal)
                        dptr(dobj+0x38,0x1000)
                        du32(dobj+0x88,dmode[0]);du32(dobj+0xd0,dmode[1])
                    else:
                        assert addr in (lock_enter,lock_exit) and a0==dobj+0xb0
                        dtrace.append("lock" if addr==lock_enter else "unlock")
                    uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                for v in (0x038ca450,lock_enter,lock_exit):
                    de.hook_add(unicorn.UC_HOOK_CODE,ctor_boundary,begin=v,end=v)
                derived_cases=[]
                for size in (0,0x128,0x129,0x12f,0x130,0x200):
                    for inline in (0,1):
                        for locking in (0,1):
                            dmode[:]=[inline,locking];dtrace.clear()
                            de.mem_write(dobj-8,bytes([0xa5])*8+bytes(0x200)+bytes([0xa5])*8)
                            de.mem_write(dexternal-8,bytes([0xa5])*8+bytes(0x40)+bytes([0xa5])*8)
                            de.reg_write(UC_ARM64_REG_X0,dobj);de.reg_write(UC_ARM64_REG_X1,size)
                            de.reg_write(UC_ARM64_REG_X2,0);de.reg_write(UC_ARM64_REG_X3,0)
                            de.reg_write(UC_ARM64_REG_SP,dsp);de.reg_write(UC_ARM64_REG_X30,dstop)
                            de.emu_start(constructor_target,dstop,count=2048)
                            assert de.reg_read(UC_ARM64_REG_PC)==dstop and de.reg_read(UC_ARM64_REG_SP)==dsp
                            accepted=(size&~7)>=0x129
                            assert de.reg_read(UC_ARM64_REG_X0)==(dobj if accepted else 0)
                            if accepted:
                                node=dobj+0x108 if inline else dexternal
                                assert dread(dobj)==derived_vptr
                                assert dread(dobj+0xd8)==node and dread(dobj+0xe0)==node
                                assert dread(node)==dobj+0xd8 and dread(node+8)==dobj+0xd8
                                assert dread(node+0x18)==0x1000-0x128
                                assert bytes(de.mem_read(node+0x10,2))==bytes([255,255])
                                assert struct.unpack("<I",bytes(de.mem_read(dobj+0xe8,4)))[0]==1
                                assert dtrace==(["base_constructor","lock","unlock","lock","unlock"] if locking else ["base_constructor"])
                            else:
                                assert not dtrace and bytes(de.mem_read(dobj,0x200))==bytes(0x200)
                            assert bytes(de.mem_read(dobj-8,8))==bytes([0xa5])*8
                            assert bytes(de.mem_read(dobj+0x200,8))==bytes([0xa5])*8
                            assert bytes(de.mem_read(dexternal-8,8))==bytes([0xa5])*8
                            assert bytes(de.mem_read(dexternal+0x40,8))==bytes([0xa5])*8
                            derived_cases.append({"size":size,"inline_node":bool(inline),"locking":bool(locking),
                                "accepted":accepted,"trace":list(dtrace),"guard_bytes_verified":True})
                assert len(derived_cases)==24
                derived_proof.update({"dynamic_cases":derived_cases,"native_derived_constructor_executed":True,
                    "base_constructor_fixture":True,"lock_import_fixture":True,"dynamic_cases_count":len(derived_cases)})
                # Verify actual registered-type range predicate and execute it
                # through the original manager virtual dispatch, not a match stub.
                assert match_va==0x038c7450 and release_va==0x038c8238
                assert len(derived_proof["match_cfg"]["instructions"])==16
                assert not derived_proof["match_cfg"]["calls"]
                release_body=decode_at(release_va+4).operands[-1].imm+BASE
                assert release_body==0x038c7240
                release_body_cfg=reachable(release_body,release_body+0x1000)
                for ins in derived_proof["match_cfg"]["instructions"]:dmap(int(ins["va"],16))
                native_match_cases=[]
                range_base=0x10000000
                for storage_mode in (0,1,2):
                    for length in (0x130,0x200,0x1000):
                        lower=range_base+(0x108 if storage_mode==1 else 0)
                        upper=range_base+length-(0 if storage_mode==1 else 0x108)
                        for arg in (lower-1,lower,lower+1,upper-1,upper,upper+1,0):
                            de.mem_write(dobj,bytes(0x200))
                            dptr(dobj,derived_vptr);dptr(dobj+0x30,range_base)
                            dptr(dobj+0x38,length);du32(dobj+0x88,storage_mode)
                            snapshot=bytes(de.mem_read(dobj,0x200))
                            de.reg_write(UC_ARM64_REG_X0,dobj);de.reg_write(UC_ARM64_REG_X1,arg)
                            de.reg_write(UC_ARM64_REG_SP,dsp);de.reg_write(UC_ARM64_REG_X30,dstop)
                            de.emu_start(match_va,dstop,count=64)
                            expected=int(lower<=arg<upper)
                            assert de.reg_read(UC_ARM64_REG_PC)==dstop
                            assert de.reg_read(UC_ARM64_REG_X0)==expected,(storage_mode,length,arg,expected)
                            assert bytes(de.mem_read(dobj,0x200))==snapshot
                            native_match_cases.append({"mode":storage_mode,"length":length,"argument":hex(arg),
                                "lower":hex(lower),"upper_exclusive":hex(upper),"result":expected})
                assert len(native_match_cases)==63
                for ins in derived_proof["match_cfg"]["instructions"]:mmap_orig(int(ins["va"],16))
                mmap_orig(derived_vptr+0x88);mptr(derived_vptr+0x88,match_va)
                actual_match_trace=[]
                def actual_match_site(uc,addr,size,user):
                    actual_match_trace.append((uc.reg_read(UC_ARM64_REG_X0),uc.reg_read(UC_ARM64_REG_X1)))
                me.hook_add(unicorn.UC_HOOK_CODE,actual_match_site,begin=match_va,end=match_va)
                native_manager_cases=[]
                for v,rb,sm in ((ma,request,1),(mb,request+0x1000,0)):
                    me.mem_write(v,bytes(0x100));mptr(v,derived_vptr)
                    mptr(v+0x30,rb);mptr(v+0x38,0x200);mu32(v+0x88,sm)
                    mptr(v+0x50,v+0x48)
                mu32(list_a,1);mptr(list_a+8,arr_a);mptr(arr_a,ma)
                mu32(list_b,1);mptr(list_b+8,arr_b);mptr(arr_b,mb)
                for arg,want,visits in ((request+0x107,0,(ma,mb)),
                    (request+0x108,ma,(ma,)),(request+0x1ff,ma,(ma,)),
                    (request+0x200,0,(ma,mb)),(request+0x1000,mb,(ma,mb)),
                    (request+0x10f7,mb,(ma,mb)),(request+0x10f8,0,(ma,mb))):
                    actual_match_trace.clear();mtrace.clear();joined_calls.clear()
                    me.reg_write(UC_ARM64_REG_X0,joined_manager);me.reg_write(UC_ARM64_REG_X1,arg)
                    me.reg_write(UC_ARM64_REG_SP,msp);me.reg_write(UC_ARM64_REG_X30,retpc)
                    me.emu_start(lookup_boundary,retpc,count=4096)
                    assert me.reg_read(UC_ARM64_REG_PC)==retpc and me.reg_read(UC_ARM64_REG_X0)==want
                    assert actual_match_trace==[(v,arg) for v in visits]
                    assert mtrace==[("lock",lock_obj),("unlock",lock_obj)]
                    native_manager_cases.append({"argument":hex(arg),"returned":hex(want),
                        "native_match_calls":len(actual_match_trace)})
                native_match_proof={"vptr":hex(derived_vptr),"match_target":hex(match_va),
                    "release_wrapper":hex(release_va),"release_body_target":hex(release_body),
                    "release_body_cfg":release_body_cfg,"direct_cases":native_match_cases,
                    "manager_cases":native_manager_cases,"native_match_adapter_calls":0,
                    "native_manager_and_match_same_execution":True,"range_upper_exclusive":True,
                    "reserved_region_size":0x108,"lock_import_fixture":True,
                    "all_production_resource_types_verified":False,"ownership_verified":False,
                    "promotion_authorized":False}
                # Exercise native release wrapper/body and real range
                # predicate. Stop only at the unresolved node recycling helper.
                recycle_va=bl_target(0x038c7330)
                assert recycle_va==0x038c8240
                assert len(release_body_cfg["instructions"])==132
                recycle_cfg=reachable(recycle_va,recycle_va+0x1000)
                for ins in release_body_cfg["instructions"]:dmap(int(ins["va"],16))
                for v in (release_va,recycle_va,derived_vptr+0x88):dmap(v)
                dptr(derived_vptr+0x88,match_va)
                release_trace=[]
                def recycle_boundary(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1)
                    assert x0==dobj and x1 in (df+0x63e0,df+0x6500)
                    release_trace.append(x1)
                    uc.reg_write(UC_ARM64_REG_X0,x1)
                    uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                de.hook_add(unicorn.UC_HOOK_CODE,recycle_boundary,begin=recycle_va,end=recycle_va)
                release_cases=[]
                for locking in (0,1):
                    for scenario in ("null","outside","disabled","tag_mismatch","null_decoded_node","inline_header","tagged_pointer"):
                        dtrace.clear();release_trace.clear()
                        de.mem_write(dobj-8,bytes([0xa5])*8+bytes(0x200)+bytes([0xa5])*8)
                        de.mem_write(df+0x6000,bytes(0x1000))
                        arg=df+0x6400
                        node=df+0x6500 if scenario=="tagged_pointer" else arg-0x20
                        dptr(dobj,derived_vptr);dptr(dobj+0x30,df+0x6000)
                        dptr(dobj+0x38,0x1000);du32(dobj+0x88,0)
                        du32(dobj+0xd0,0x12340000|locking|(2 if scenario=="disabled" else 0))
                        free_sentinel=dobj+0xd8;used_sentinel=dobj+0xf0
                        dptr(free_sentinel,free_sentinel);dptr(free_sentinel+8,free_sentinel)
                        dptr(used_sentinel,node);dptr(used_sentinel+8,node)
                        du32(dobj+0x100,1);du32(dobj+0x104,0)
                        dptr(node,used_sentinel);dptr(node+8,used_sentinel)
                        de.mem_write(node+0x10,struct.pack("<HH",0x4321 if scenario=="tag_mismatch" else 0x1234,4))
                        dptr(node+0x18,0x80)
                        if scenario=="tagged_pointer":dptr(arg-8,node|1)
                        elif scenario=="null_decoded_node":
                            dptr(arg-8,1)
                            dptr(used_sentinel,used_sentinel);dptr(used_sentinel+8,used_sentinel)
                            du32(dobj+0x100,0)
                        if scenario=="null":arg=0
                        elif scenario=="outside":arg=df+0x7000
                        obj_before=bytearray(de.mem_read(dobj-8,0x210))
                        data_before=bytearray(de.mem_read(df+0x6000,0x1000))
                        de.reg_write(UC_ARM64_REG_X0,dobj);de.reg_write(UC_ARM64_REG_X1,arg)
                        de.reg_write(UC_ARM64_REG_SP,dsp);de.reg_write(UC_ARM64_REG_X30,dstop)
                        de.emu_start(release_va,dstop,count=4096)
                        assert de.reg_read(UC_ARM64_REG_PC)==dstop and de.reg_read(UC_ARM64_REG_SP)==dsp
                        success=scenario in ("inline_header","tagged_pointer")
                        assert de.reg_read(UC_ARM64_REG_X0)==(0x84 if success else 0),(scenario,locking)
                        assert release_trace==([node] if success else []),(scenario,release_trace)
                        if success:
                            struct.pack_into("<QQ",obj_before,8+0xf0,used_sentinel,used_sentinel)
                            struct.pack_into("<I",obj_before,8+0x100,0)
                            off=node-(df+0x6000)
                            struct.pack_into("<QQ",data_before,off,0,0)
                            struct.pack_into("<H",data_before,off+0x12,0)
                            struct.pack_into("<Q",data_before,off+0x18,0x84)
                        assert bytes(de.mem_read(dobj-8,0x210))==bytes(obj_before),(scenario,"object")
                        assert bytes(de.mem_read(df+0x6000,0x1000))==bytes(data_before),(scenario,"resource")
                        expected_locks=[]
                        if locking and scenario not in ("null","outside","disabled"):
                            expected_locks=["lock","unlock"] if scenario!="null_decoded_node" else ["lock","lock","unlock","lock","unlock","unlock"]
                        assert dtrace==expected_locks,(scenario,locking,dtrace)
                        release_cases.append({"case":scenario,"locking":bool(locking),"result_size":0x84 if success else 0,
                            "recycle_calls":len(release_trace),"lock_trace":list(dtrace),"object_and_resource_memory_verified":True})
                assert len(release_cases)==14
                release_proof={"wrapper":hex(release_va),"body":hex(release_body),"recycle_target":hex(recycle_va),
                    "recycle_cfg":recycle_cfg,"cases":release_cases,"native_wrapper_body_match_executed":True,
                    "native_match_fixture":False,"recycle_helper_fixture":True,"lock_import_fixture":True,
                    "actual_heap_recycling_verified":False,"ownership_verified":False,"promotion_authorized":False}
                # Execute the complete native recycler independently.
                # No hooks, imports, or replacement algorithms in this path.
                assert len(recycle_cfg["instructions"])==165 and not recycle_cfg["calls"]
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
                rpages=set()
                for ins in recycle_cfg["instructions"]:
                    page=int(ins["va"],16)&~4095
                    if page not in rpages:
                        re.mem_map(page,4096,UC_PROT_READ|UC_PROT_EXEC)
                        re.mem_write(page,raw(page-BASE,4096));rpages.add(page)
                rf=0x7d000000;re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                robj=rf+0x1000;rheap=rf+0x3000;rstop=rf+0x8000;rsp=rf+0xf000
                rsentinel=robj+0xd8;rnew=0x400;rnew_size=0x80
                scenarios_recycle=[
                    ("empty",(),False,False),
                    ("append_gap",((0x200,0x80),),False,False),
                    ("append_left",((0x300,0xe0),),True,False),
                    ("prepend_gap",((0x600,0x80),),False,False),
                    ("prepend_right",((0x4a0,0x80),),False,True),
                    ("middle_gap",((0x200,0x80),(0x600,0x80)),False,False),
                    ("middle_left",((0x300,0xe0),(0x600,0x80)),True,False),
                    ("middle_right",((0x200,0x80),(0x4a0,0x80)),False,True),
                    ("middle_both",((0x300,0xe0),(0x4a0,0x80)),True,True)]
                recycler_cases=[]
                for strategy in (0,1,2):
                    for name,old,left,right in scenarios_recycle:
                        # Strategies 0 and 2 may select the physical-block scan
                        # for multi-node lists. Test those separately.
                        if strategy!=1 and len(old)>1:continue
                        obj_image=bytearray(0x210);obj_image[:8]=bytes([0xa5])*8;obj_image[-8:]=bytes([0xa5])*8
                        heap_image=bytearray(0x1010);heap_image[:8]=bytes([0xa5])*8;heap_image[-8:]=bytes([0xa5])*8
                        struct.pack_into("<QQ",obj_image,8+0x30,rheap,0x1000)
                        obj_image[8+0xd5]=strategy
                        struct.pack_into("<I",obj_image,8+0xe8,len(old))
                        # Keep the strategy-0 small-list branch deterministic.
                        struct.pack_into("<I",obj_image,8+0x100,4)
                        def write_list(image,heap,nodes):
                            ptrs=[rheap+off for off,_ in nodes]
                            struct.pack_into("<QQ",image,8+0xd8,ptrs[-1] if ptrs else rsentinel,
                                ptrs[0] if ptrs else rsentinel)
                            for j,(off,_) in enumerate(nodes):
                                struct.pack_into("<QQ",heap,8+off,ptrs[j-1] if j else rsentinel,
                                    ptrs[j+1] if j+1<len(ptrs) else rsentinel)
                        for off,sz in old:
                            struct.pack_into("<H",heap_image,8+off+0x10,0xffff)
                            struct.pack_into("<Q",heap_image,8+off+0x18,sz)
                        struct.pack_into("<H",heap_image,8+rnew+0x10,0x1234)
                        struct.pack_into("<Q",heap_image,8+rnew+0x18,rnew_size)
                        write_list(obj_image,heap_image,old)
                        re.mem_write(robj-8,bytes(obj_image));re.mem_write(rheap-8,bytes(heap_image))
                        expected_obj=bytearray(obj_image);expected_heap=bytearray(heap_image)
                        result_off=rnew;result_size=rnew_size;remaining=dict(old)
                        if left:
                            prev_off,prev_size=max((off,sz) for off,sz in old if off<rnew)
                            assert prev_off+0x20+prev_size==rnew
                            result_off=prev_off;result_size+=prev_size+0x20
                        else:struct.pack_into("<H",expected_heap,8+rnew+0x10,0xffff)
                        if right:
                            next_off,next_size=min((off,sz) for off,sz in old if off>rnew)
                            assert rnew+0x20+rnew_size==next_off
                            result_size+=next_size+0x20;del remaining[next_off]
                            struct.pack_into("<QQ",expected_heap,8+next_off,0,0)
                        remaining[result_off]=result_size
                        struct.pack_into("<Q",expected_heap,8+result_off+0x18,result_size)
                        final_nodes=sorted(remaining.items())
                        struct.pack_into("<I",expected_obj,8+0xe8,len(final_nodes))
                        write_list(expected_obj,expected_heap,final_nodes)
                        re.reg_write(UC_ARM64_REG_X0,robj);re.reg_write(UC_ARM64_REG_X1,rheap+rnew)
                        re.reg_write(UC_ARM64_REG_SP,rsp);re.reg_write(UC_ARM64_REG_X30,rstop)
                        re.emu_start(recycle_va,rstop,count=4096)
                        assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                        assert re.reg_read(UC_ARM64_REG_X0)==rheap+result_off,(strategy,name,"return")
                        assert bytes(re.mem_read(robj-8,0x210))==bytes(expected_obj),(strategy,name,"object")
                        assert bytes(re.mem_read(rheap-8,0x1010))==bytes(expected_heap),(strategy,name,"heap")
                        recycler_cases.append({"strategy":strategy,"case":name,"left_merge":left,"right_merge":right,
                            "free_count_before":len(old),"free_count_after":len(final_nodes),"returned_size":result_size,
                            "complete_memory_and_guards_verified":True})
                assert len(recycler_cases)==19
                recycler_proof={"entry":hex(recycle_va),"cases":recycler_cases,"native_recycler_executed":True,
                    "external_calls":0,"left_right_double_merge_verified":True,"physical_scan_strategy_verified":False,
                    "production_heap_ownership_verified":False,"promotion_authorized":False}
                # Force the physical-block scan in both adaptive strategies.
                # Populate a contiguous allocated block between the released
                # block and the next free block; trace the original scan PCs.
                scan_trace=[]
                def recycler_scan_site(uc,addr,size,user):scan_trace.append(addr)
                for va in (0x038c82d0,0x038c8300,0x038c830c,0x038c8318,0x038c83bc):
                    re.hook_add(unicorn.UC_HOOK_CODE,recycler_scan_site,begin=va,end=va)
                physical_cases=[]
                for strategy in (0,2):
                    for storage_mode in (0,1):
                        for gap in (False,True):
                            for left_adjacent in (False,True):
                                oi=bytearray(0x210);hi=bytearray(0x1010)
                                oi[:8]=oi[-8:]=bytes([0xa5])*8;hi[:8]=hi[-8:]=bytes([0xa5])*8
                                struct.pack_into("<QQ",oi,8+0x30,rheap,0x1000)
                                struct.pack_into("<I",oi,8+0x88,storage_mode)
                                oi[8+0xd5]=strategy
                                struct.pack_into("<I",oi,8+0xe8,2)
                                struct.pack_into("<I",oi,8+0x100,2)
                                prev_off=0x300 if left_adjacent else 0x200
                                prev_size=0xe0 if left_adjacent else 0x80
                                next_off=0x540 if gap else 0x4a0
                                old=((prev_off,prev_size),(next_off,0x80))
                                for off,sz in old:
                                    struct.pack_into("<H",hi,8+off+0x10,0xffff)
                                    struct.pack_into("<Q",hi,8+off+0x18,sz)
                                struct.pack_into("<H",hi,8+rnew+0x10,0x1234)
                                struct.pack_into("<Q",hi,8+rnew+0x18,rnew_size)
                                if gap:
                                    struct.pack_into("<H",hi,8+0x4a0+0x10,0x1234)
                                    struct.pack_into("<Q",hi,8+0x4a0+0x18,0x80)
                                write_list(oi,hi,old)
                                eo=bytearray(oi);eh=bytearray(hi);remaining=dict(old)
                                result_off=prev_off if left_adjacent else rnew
                                result_size=rnew_size+(prev_size+0x20 if left_adjacent else 0)
                                if not left_adjacent:struct.pack_into("<H",eh,8+rnew+0x10,0xffff)
                                if not gap:
                                    result_size+=0xa0;del remaining[next_off]
                                    struct.pack_into("<QQ",eh,8+next_off,0,0)
                                remaining[result_off]=result_size
                                struct.pack_into("<Q",eh,8+result_off+0x18,result_size)
                                struct.pack_into("<I",eo,8+0xe8,len(remaining))
                                write_list(eo,eh,sorted(remaining.items()))
                                re.mem_write(robj-8,bytes(oi));re.mem_write(rheap-8,bytes(hi))
                                scan_trace.clear()
                                re.reg_write(UC_ARM64_REG_X0,robj);re.reg_write(UC_ARM64_REG_X1,rheap+rnew)
                                re.reg_write(UC_ARM64_REG_SP,rsp);re.reg_write(UC_ARM64_REG_X30,rstop)
                                re.emu_start(recycle_va,rstop,count=4096)
                                assert re.reg_read(UC_ARM64_REG_PC)==rstop
                                assert re.reg_read(UC_ARM64_REG_X0)==rheap+result_off
                                assert 0x038c82d0 in scan_trace and 0x038c83bc in scan_trace
                                assert (0x038c8318 in scan_trace)==gap,(strategy,storage_mode,gap,scan_trace)
                                assert bytes(re.mem_read(robj-8,0x210))==bytes(eo)
                                assert bytes(re.mem_read(rheap-8,0x1010))==bytes(eh)
                                physical_cases.append({"strategy":strategy,"storage_mode":storage_mode,"allocated_gap":gap,
                                    "left_adjacent":left_adjacent,"returned_size":result_size,
                                    "scan_sites":[hex(v) for v in scan_trace],"memory_verified":True})
                assert len(physical_cases)==16
                physical_proof={"cases":physical_cases,"adaptive_physical_scan_executed":True,
                    "allocated_block_skip_verified":True,"both_storage_modes_verified":True,
                    "production_heap_ownership_verified":False,"promotion_authorized":False}
                selection_proof["native_resource_physical_scan_proof"]=physical_proof
                print("REMAKE_RESOURCE_PHYSICAL_SCAN_PROOF",json.dumps(physical_proof),flush=True)
                # Join the native release wrapper/body, range predicate and
                # recycler. Only synchronization imports remain modeled.
                def rmap(va):
                    page=va&~4095
                    if page not in rpages:
                        re.mem_map(page,4096,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                        re.mem_write(page,raw(page-BASE,4096));rpages.add(page)
                # Fresh emulator: hooks must be installed before the first
                # translation of any block; do not reuse the recycler TB cache.
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
                rpages=set()
                re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                for graph in (recycle_cfg,release_body_cfg,derived_proof["match_cfg"]):
                    for ins in graph["instructions"]:rmap(int(ins["va"],16))
                for va in (release_va,derived_vptr+0x88,lock_enter,lock_exit):rmap(va)
                re.mem_write(derived_vptr+0x88,struct.pack("<Q",match_va))
                release_join_trace=[]
                def release_join_site(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0)
                    x1=uc.reg_read(UC_ARM64_REG_X1)
                    if addr in (lock_enter,lock_exit):
                        assert x0==robj+0xb0
                        release_join_trace.append(("lock" if addr==lock_enter else "unlock",x0))
                        uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                    else:
                        assert addr in (match_va,recycle_va) and x0==robj
                        release_join_trace.append(("match" if addr==match_va else "recycle",x1))
                for va in (lock_enter,lock_exit,match_va,recycle_va):
                    re.hook_add(unicorn.UC_HOOK_CODE,release_join_site,begin=va,end=va)
                release_join_cases=[]
                for locking in (0,1):
                    for tagged in (False,True):
                        for name,old,left,right in scenarios_recycle:
                            oi=bytearray(0x210);hi=bytearray(0x1010)
                            oi[:8]=oi[-8:]=bytes([0xa5])*8;hi[:8]=hi[-8:]=bytes([0xa5])*8
                            struct.pack_into("<Q",oi,8,derived_vptr)
                            struct.pack_into("<QQ",oi,8+0x30,rheap,0x1000)
                            struct.pack_into("<I",oi,8+0xd0,0x12340000|locking)
                            oi[8+0xd5]=1
                            struct.pack_into("<I",oi,8+0xe8,len(old))
                            struct.pack_into("<I",oi,8+0x100,1)
                            used=robj+0xf0;node=rheap+rnew
                            struct.pack_into("<QQ",oi,8+0xf0,node,node)
                            struct.pack_into("<QQ",hi,8+rnew,used,used)
                            for off,sz in old:
                                struct.pack_into("<H",hi,8+off+0x10,0xffff)
                                struct.pack_into("<Q",hi,8+off+0x18,sz)
                            struct.pack_into("<HH",hi,8+rnew+0x10,0x1234,4)
                            struct.pack_into("<Q",hi,8+rnew+0x18,rnew_size-4)
                            arg=rheap+(0x700 if tagged else rnew+0x20)
                            if tagged:struct.pack_into("<Q",hi,8+0x700-8,node|1)
                            write_list(oi,hi,old)
                            eo=bytearray(oi);eh=bytearray(hi)
                            struct.pack_into("<QQ",eo,8+0xf0,used,used)
                            struct.pack_into("<I",eo,8+0x100,0)
                            struct.pack_into("<QQ",eh,8+rnew,0,0)
                            struct.pack_into("<H",eh,8+rnew+0x12,0)
                            struct.pack_into("<Q",eh,8+rnew+0x18,rnew_size)
                            remaining=dict(old);result_off=rnew;result_size=rnew_size
                            if left:
                                prev_off,prev_size=max((off,sz) for off,sz in old if off<rnew)
                                result_off=prev_off;result_size+=prev_size+0x20
                            else:struct.pack_into("<H",eh,8+rnew+0x10,0xffff)
                            if right:
                                next_off,next_size=min((off,sz) for off,sz in old if off>rnew)
                                result_size+=next_size+0x20;del remaining[next_off]
                                struct.pack_into("<QQ",eh,8+next_off,0,0)
                            remaining[result_off]=result_size
                            struct.pack_into("<Q",eh,8+result_off+0x18,result_size)
                            struct.pack_into("<I",eo,8+0xe8,len(remaining))
                            write_list(eo,eh,sorted(remaining.items()))
                            re.mem_write(robj-8,bytes(oi));re.mem_write(rheap-8,bytes(hi))
                            release_join_trace.clear()
                            re.reg_write(UC_ARM64_REG_X0,robj);re.reg_write(UC_ARM64_REG_X1,arg)
                            re.reg_write(UC_ARM64_REG_SP,rsp);re.reg_write(UC_ARM64_REG_X30,rstop)
                            re.emu_start(release_va,rstop,count=8192)
                            assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                            assert re.reg_read(UC_ARM64_REG_X0)==result_size,(name,tagged,locking)
                            expected_trace=[("match",arg)]+([("lock",robj+0xb0)] if locking else [])+[("recycle",node)]+([("unlock",robj+0xb0)] if locking else [])
                            assert release_join_trace==expected_trace,(name,release_join_trace,expected_trace)
                            assert bytes(re.mem_read(robj-8,0x210))==bytes(eo),(name,"object")
                            assert bytes(re.mem_read(rheap-8,0x1010))==bytes(eh),(name,"heap")
                            release_join_cases.append({"case":name,"tagged_header":tagged,"locking":bool(locking),
                                "returned_size":result_size,"free_count_after":len(remaining),
                                "native_trace":[[k,hex(v)] for k,v in release_join_trace],
                                "complete_memory_and_guards_verified":True})
                assert len(release_join_cases)==36
                release_join_proof={"cases":release_join_cases,"native_release_match_recycle_same_execution":True,
                    "match_adapter_calls":0,"recycle_adapter_calls":0,"lock_import_fixture":True,
                    "actual_production_heap_ownership_verified":False,"promotion_authorized":False}
                # Independent end-to-end cleanup fixture, with the actual
                # registered-type vtable, manager and allocator instructions.
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM);rpages=set()
                re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                for graph in (helper_cfg,manager_cfg,recycle_cfg,release_body_cfg,derived_proof["match_cfg"]):
                    for ins in graph["instructions"]:rmap(int(ins["va"],16))
                for va in (release_va,derived_vptr+0x38,derived_vptr+0x88,lock_enter,lock_exit,manager_got,tls_got):
                    rmap(va)
                re.mem_map(global_page,4096,UC_PROT_READ|UC_PROT_WRITE)
                def eptr(addr,value):re.mem_write(addr,struct.pack("<Q",value))
                eptr(derived_vptr+0x38,release_va);eptr(derived_vptr+0x88,match_va)
                clean_obj=rf+0x6000;clean_cell=rf+0x6100;clean_manager=rf+0x6200
                clean_tls=rf+0x6300;clean_array=rf+0x6400
                eptr(manager_got,clean_cell);eptr(clean_cell,clean_manager)
                eptr(tls_got,clean_tls);eptr(clean_tls,0)
                re.mem_write(list_a,struct.pack("<IIQ",1,1,clean_array))
                eptr(clean_array,robj)
                re.mem_write(list_b,struct.pack("<IIQ",0,0,0))
                full_trace=[]
                def full_chain_site(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1)
                    if addr in (lock_enter,lock_exit):
                        assert x0 in (robj+0xb0,lock_obj)
                        full_trace.append(("lock" if addr==lock_enter else "unlock",x0))
                        uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                    elif addr==lookup_boundary:
                        assert x0==clean_manager
                        full_trace.append(("lookup",x1))
                    else:
                        assert x0==robj
                        full_trace.append(({match_va:"match",release_va:"release",recycle_va:"recycle"}[addr],x1))
                for va in (lock_enter,lock_exit,lookup_boundary,match_va,release_va,recycle_va):
                    re.hook_add(unicorn.UC_HOOK_CODE,full_chain_site,begin=va,end=va)
                full_cases=[]
                for locking in (0,1):
                    for first in (False,True):
                        for second in (False,True):
                            oi=bytearray(0x210);hi=bytearray(0x1010)
                            oi[:8]=oi[-8:]=bytes([0xa5])*8;hi[:8]=hi[-8:]=bytes([0xa5])*8
                            struct.pack_into("<Q",oi,8,derived_vptr)
                            struct.pack_into("<QQ",oi,8+0x30,rheap,0x1000)
                            struct.pack_into("<Q",oi,8+0x50,robj+0x48)
                            struct.pack_into("<I",oi,8+0xd0,0x12340000|locking);oi[8+0xd5]=1
                            write_list(oi,hi,())
                            allocated=[off for off,enabled in ((0x400,first),(0x4a0,second)) if enabled]
                            used=robj+0xf0;nodes=[rheap+off for off in allocated]
                            struct.pack_into("<QQ",oi,8+0xf0,nodes[-1] if nodes else used,nodes[0] if nodes else used)
                            struct.pack_into("<I",oi,8+0x100,len(nodes))
                            for j,off in enumerate(allocated):
                                struct.pack_into("<QQ",hi,8+off,nodes[j-1] if j else used,nodes[j+1] if j+1<len(nodes) else used)
                                struct.pack_into("<HH",hi,8+off+0x10,0x1234,0)
                                struct.pack_into("<Q",hi,8+off+0x18,0x80)
                            co=bytearray([0xa5])*0x70
                            struct.pack_into("<Q",co,8+0x40,rheap+0x428 if first else 0)
                            struct.pack_into("<Q",co,8+0x30,rheap+0x4c0 if second else 0)
                            eo=bytearray(oi);eh=bytearray(hi);ec=bytearray(co)
                            struct.pack_into("<QQ",ec,8+8,0xffffffff,0xffffffff)
                            struct.pack_into("<I",ec,8+0x1c,0)
                            if first:
                                struct.pack_into("<Q",ec,8+0x40,0);struct.pack_into("<I",ec,8+0x38,0)
                            if second:
                                struct.pack_into("<Q",ec,8+0x30,0);struct.pack_into("<I",ec,8+0x28,0)
                            struct.pack_into("<QQ",eo,8+0xf0,used,used);struct.pack_into("<I",eo,8+0x100,0)
                            for off in allocated:struct.pack_into("<QQ",eh,8+off,0,0)
                            free_nodes=[]
                            if allocated:
                                off=allocated[0];sz=0x120 if len(allocated)==2 else 0x80
                                struct.pack_into("<H",eh,8+off+0x10,0xffff)
                                struct.pack_into("<Q",eh,8+off+0x18,sz)
                                free_nodes=[(off,sz)]
                            struct.pack_into("<I",eo,8+0xe8,len(free_nodes));write_list(eo,eh,free_nodes)
                            re.mem_write(robj-8,bytes(oi));re.mem_write(rheap-8,bytes(hi));re.mem_write(clean_obj-8,bytes(co))
                            full_trace.clear()
                            re.reg_write(UC_ARM64_REG_X0,clean_obj);re.reg_write(UC_ARM64_REG_SP,rsp)
                            re.reg_write(UC_ARM64_REG_X30,rstop);re.emu_start(cleanup_helper,rstop,count=16384)
                            assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                            want=[]
                            for off in allocated:
                                arg=rheap+off+0x20
                                want.extend([("lookup",arg),("lock",lock_obj),("match",arg),("unlock",lock_obj),
                                    ("release",arg),("match",arg)])
                                if locking:want.append(("lock",robj+0xb0))
                                want.append(("recycle",rheap+off))
                                if locking:want.append(("unlock",robj+0xb0))
                            assert full_trace==want,(locking,first,second,full_trace,want)
                            assert bytes(re.mem_read(robj-8,0x210))==bytes(eo),(locking,first,second,"object")
                            assert bytes(re.mem_read(rheap-8,0x1010))==bytes(eh),(locking,first,second,"heap")
                            assert bytes(re.mem_read(clean_obj-8,0x70))==bytes(ec),(locking,first,second,"cleanup")
                            full_cases.append({"locking":bool(locking),"first":first,"second":second,
                                "native_recycle_calls":len(allocated),"final_free_nodes":free_nodes,
                                "trace":[[k,hex(v)] for k,v in full_trace],"complete_memory_and_guards_verified":True})
                assert len(full_cases)==8
                full_proof={"cases":full_cases,"native_cleanup_manager_match_release_recycle_same_execution":True,
                    "lookup_adapter_calls":0,"match_adapter_calls":0,"release_adapter_calls":0,"recycle_adapter_calls":0,
                    "lock_import_fixture":True,"production_heap_ownership_verified":False,"promotion_authorized":False}
                # Execute the original outer destructor entry to its tail
                # transfer, including the native first helper's null-global path
                # and the already verified resource cleanup chain.
                entry_graph=cleanup_deep["entry_cfg"]
                first_graph=cleanup_deep["first_helper_cfg"]
                entry_va=int(entry_graph["entry"],16);tail_va=0x03868660
                first_got=got_at(0x03407514,0x0340751c)
                outer_got=[got_at(0x03587360,0x03587368),
                    got_at(0x03587364,0x03587378),got_at(0x035873bc,0x03587400)]
                outer_vptrs=[]
                for g in outer_got:
                    val=relative(g);assert isinstance(val,int)
                    outer_vptrs.append(BASE+val+16)
                assert len(set(outer_vptrs))==3
                # A new emulator prevents previously translated blocks from
                # obscuring newly installed trace hooks.
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM);rpages=set()
                re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                for graph in (entry_graph,first_graph,helper_cfg,manager_cfg,recycle_cfg,
                              release_body_cfg,derived_proof["match_cfg"]):
                    for ins in graph["instructions"]:rmap(int(ins["va"],16))
                for va in (release_va,derived_vptr+0x38,derived_vptr+0x88,lock_enter,lock_exit,
                           manager_got,tls_got,first_got,*outer_got):rmap(va)
                re.mem_map(global_page,4096,UC_PROT_READ|UC_PROT_WRITE)
                eptr(derived_vptr+0x38,release_va);eptr(derived_vptr+0x88,match_va)
                eptr(manager_got,clean_cell);eptr(clean_cell,clean_manager)
                eptr(tls_got,clean_tls);eptr(clean_tls,0)
                first_cell=rf+0x6500;eptr(first_got,first_cell);eptr(first_cell,0)
                for g,v in zip(outer_got,outer_vptrs):eptr(g,v-16)
                re.mem_write(list_a,struct.pack("<IIQ",1,1,clean_array))
                eptr(clean_array,robj);re.mem_write(list_b,struct.pack("<IIQ",0,0,0))
                outer=rf+0x9000;member=rf+0xc000;member_vtable=rf+0xc100;member_stub=rf+0xc200
                eptr(member,member_vtable);eptr(member_vtable+8,member_stub)
                entry_trace=[]
                def entry_boundary(uc,addr,size,user):
                    if addr in (lock_enter,lock_exit,lookup_boundary,match_va,release_va,recycle_va):
                        full_chain_site(uc,addr,size,user)
                    else:
                        x0=uc.reg_read(UC_ARM64_REG_X0)
                        if addr==member_stub:
                            assert x0==member
                            entry_trace.append(("member_virtual",x0))
                            uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                        else:
                            assert addr in (0x03407504,cleanup_helper)
                            entry_trace.append(("first_helper" if addr==0x03407504 else "cleanup",x0))
                for va in (lock_enter,lock_exit,lookup_boundary,match_va,release_va,recycle_va,0x03407504,cleanup_helper,member_stub):
                    re.hook_add(unicorn.UC_HOOK_CODE,entry_boundary,begin=va,end=va)
                entry_cases=[]
                for locking in (0,1):
                    for present in (False,True):
                        for has_resource in (False,True):
                            oi=bytearray(0x210);hi=bytearray(0x1010)
                            oi[:8]=oi[-8:]=bytes([0xa5])*8;hi[:8]=hi[-8:]=bytes([0xa5])*8
                            struct.pack_into("<Q",oi,8,derived_vptr)
                            struct.pack_into("<QQ",oi,8+0x30,rheap,0x1000)
                            struct.pack_into("<Q",oi,8+0x50,robj+0x48)
                            struct.pack_into("<I",oi,8+0xd0,0x12340000|locking);oi[8+0xd5]=1
                            write_list(oi,hi,())
                            node=rheap+0x400;used=robj+0xf0
                            struct.pack_into("<QQ",oi,8+0xf0,*((node,node) if has_resource else (used,used)))
                            struct.pack_into("<I",oi,8+0x100,int(has_resource))
                            if has_resource:
                                struct.pack_into("<QQ",hi,8+0x400,used,used)
                                struct.pack_into("<H",hi,8+0x410,0x1234)
                                struct.pack_into("<Q",hi,8+0x418,0x80)
                            outer_image=bytearray([0xa5])*0x1a10
                            struct.pack_into("<Q",outer_image,8+0x1a8+0x40,rheap+0x428 if has_resource else 0)
                            struct.pack_into("<Q",outer_image,8+0x1a8+0x30,0)
                            struct.pack_into("<Q",outer_image,8+0x208,member if present else 0)
                            expected=bytearray(outer_image)
                            struct.pack_into("<I",expected,8+0x193c,0)
                            for off in range(0x268,0x1781,0x168):
                                struct.pack_into("<QQ",expected,8+off,*outer_vptrs[:2])
                            struct.pack_into("<Q",expected,8,outer_vptrs[2])
                            struct.pack_into("<QQ",expected,8+0x1a8+8,0xffffffff,0xffffffff)
                            struct.pack_into("<I",expected,8+0x1a8+0x1c,0)
                            if has_resource:
                                struct.pack_into("<Q",expected,8+0x1a8+0x40,0)
                                struct.pack_into("<I",expected,8+0x1a8+0x38,0)
                            if present:struct.pack_into("<Q",expected,8+0x208,0)
                            eo=bytearray(oi);eh=bytearray(hi)
                            if has_resource:
                                struct.pack_into("<QQ",eo,8+0xf0,used,used)
                                struct.pack_into("<I",eo,8+0x100,0)
                                struct.pack_into("<I",eo,8+0xe8,1)
                                struct.pack_into("<H",eh,8+0x410,0xffff)
                                write_list(eo,eh,((0x400,0x80),))
                            re.mem_write(robj-8,bytes(oi));re.mem_write(rheap-8,bytes(hi))
                            re.mem_write(outer-8,bytes(outer_image))
                            full_trace.clear();entry_trace.clear()
                            re.reg_write(UC_ARM64_REG_X0,outer);re.reg_write(UC_ARM64_REG_SP,rsp)
                            re.reg_write(UC_ARM64_REG_X30,rstop)
                            re.emu_start(entry_va,tail_va,count=32768)
                            assert re.reg_read(UC_ARM64_REG_PC)==tail_va
                            assert re.reg_read(UC_ARM64_REG_SP)==rsp and re.reg_read(UC_ARM64_REG_X0)==outer
                            assert re.reg_read(UC_ARM64_REG_X30)==rstop
                            want_entry=[("first_helper",outer+0x193c),("cleanup",outer+0x1a8)]
                            if present:want_entry.append(("member_virtual",member))
                            assert entry_trace==want_entry
                            want=[]
                            if has_resource:
                                arg=rheap+0x420
                                want=[("lookup",arg),("lock",lock_obj),("match",arg),("unlock",lock_obj),
                                    ("release",arg),("match",arg)]
                                if locking:want.append(("lock",robj+0xb0))
                                want.append(("recycle",node))
                                if locking:want.append(("unlock",robj+0xb0))
                            assert full_trace==want
                            assert bytes(re.mem_read(outer-8,len(expected)))==bytes(expected)
                            assert bytes(re.mem_read(robj-8,0x210))==bytes(eo)
                            assert bytes(re.mem_read(rheap-8,0x1010))==bytes(eh)
                            entry_cases.append({"locking":bool(locking),"member_present":present,"resource_present":has_resource,
                                "original_entry_executed":True,"tail_transfer_reached":True,"all_memory_verified":True})
                assert len(entry_cases)==8
                entry_proof={"entry":hex(entry_va),"tail_target":hex(tail_va),"cases":entry_cases,
                    "vptrs":[hex(v) for v in outer_vptrs],"paired_vptr_rewrites":16,
                    "first_helper_null_global_path_verified":True,"member_virtual_fixture":True,
                    "tail_body_executed":False,"production_ownership_verified":False,"promotion_authorized":False}
                # Execute the original tail destructor with real recursive
                # first-helper traversal for state 0, and native resource release.
                # The final synchronization teardown and member virtual method
                # are explicitly bounded fixtures.
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM);rpages=set()
                re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                tail_first=cleanup_deep["tail_first_helper_cfg"]
                for graph in (tail_cfg,tail_first,manager_cfg,recycle_cfg,release_body_cfg,derived_proof["match_cfg"]):
                    for ins in graph["instructions"]:rmap(int(ins["va"],16))
                tail_sync=bl_target(0x03868708);assert tail_sync==0x038e1a84
                tail_vptr=materialized(0x03868670,0x03868674)
                for va in (release_va,derived_vptr+0x38,derived_vptr+0x88,lock_enter,lock_exit,manager_got,tls_got,tail_sync):
                    rmap(va)
                re.mem_map(global_page,4096,UC_PROT_READ|UC_PROT_WRITE)
                eptr(derived_vptr+0x38,release_va);eptr(derived_vptr+0x88,match_va)
                eptr(manager_got,clean_cell);eptr(clean_cell,clean_manager)
                eptr(tls_got,clean_tls);eptr(clean_tls,0)
                re.mem_write(list_a,struct.pack("<IIQ",1,1,clean_array))
                eptr(clean_array,robj);re.mem_write(list_b,struct.pack("<IIQ",0,0,0))
                child=rf+0xc400
                eptr(member,member_vtable);eptr(member_vtable+8,member_stub)
                tail_trace=[]
                def tail_boundary(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1)
                    if addr in (lock_enter,lock_exit):
                        assert x0 in (outer+0x188,child+0x188,robj+0xb0,lock_obj)
                        tail_trace.append(("lock" if addr==lock_enter else "unlock",x0))
                        uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                    elif addr==tail_sync:
                        assert x0==outer+0x168
                        tail_trace.append(("sync_teardown",x0))
                        uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                    elif addr==member_stub:
                        assert x0==member
                        tail_trace.append(("member_virtual",x0))
                        uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                    elif addr==0x03868800:
                        assert x0 in (outer,child);tail_trace.append(("first_helper",x0))
                    elif addr==lookup_boundary:
                        assert x0==clean_manager;tail_trace.append(("lookup",x1))
                    else:
                        assert x0==robj
                        tail_trace.append(({match_va:"match",release_va:"release",recycle_va:"recycle"}[addr],x1))
                for va in (lock_enter,lock_exit,tail_sync,member_stub,0x03868800,lookup_boundary,match_va,release_va,recycle_va):
                    re.hook_add(unicorn.UC_HOOK_CODE,tail_boundary,begin=va,end=va)
                tail_cases=[]
                for locking in (0,1):
                    for child_present in (False,True):
                        for resource_present in (False,True):
                            for member_present in (False,True):
                                oi=bytearray(0x210);hi=bytearray(0x1010)
                                oi[:8]=oi[-8:]=bytes([0xa5])*8;hi[:8]=hi[-8:]=bytes([0xa5])*8
                                struct.pack_into("<Q",oi,8,derived_vptr)
                                struct.pack_into("<QQ",oi,8+0x30,rheap,0x1000)
                                struct.pack_into("<Q",oi,8+0x50,robj+0x48)
                                struct.pack_into("<I",oi,8+0xd0,0x12340000|locking);oi[8+0xd5]=1
                                write_list(oi,hi,())
                                node=rheap+0x400;used=robj+0xf0
                                struct.pack_into("<QQ",oi,8+0xf0,*((node,node) if resource_present else (used,used)))
                                struct.pack_into("<I",oi,8+0x100,int(resource_present))
                                if resource_present:
                                    struct.pack_into("<QQ",hi,8+0x400,used,used)
                                    struct.pack_into("<H",hi,8+0x410,0x1234)
                                    struct.pack_into("<Q",hi,8+0x418,0x80)
                                ti=bytearray(0x210);ci=bytearray(0x210)
                                ti[:8]=ti[-8:]=bytes([0xa5])*8;ci[:8]=ci[-8:]=bytes([0xa5])*8
                                struct.pack_into("<Q",ti,8+0x10,rheap+0x420 if resource_present else 0)
                                struct.pack_into("<I",ti,8+8,0x13572468)
                                struct.pack_into("<Q",ti,8+0xa0,member if member_present else 0)
                                struct.pack_into("<Q",ti,8+0x68,child+0x20 if child_present else outer+0x68)
                                struct.pack_into("<I",ti,8+0x7c,0x20)
                                struct.pack_into("<Q",ci,8+0x20,outer+0x68)
                                struct.pack_into("<Q",ci,8+0x68,child+0x68)
                                et=bytearray(ti);eo=bytearray(oi);eh=bytearray(hi)
                                struct.pack_into("<Q",et,8,tail_vptr)
                                if resource_present:
                                    struct.pack_into("<Q",et,8+0x10,0);struct.pack_into("<I",et,8+8,0)
                                    struct.pack_into("<QQ",eo,8+0xf0,used,used)
                                    struct.pack_into("<I",eo,8+0x100,0);struct.pack_into("<I",eo,8+0xe8,1)
                                    struct.pack_into("<H",eh,8+0x410,0xffff)
                                    write_list(eo,eh,((0x400,0x80),))
                                if member_present:struct.pack_into("<Q",et,8+0xa0,0)
                                re.mem_write(robj-8,bytes(oi));re.mem_write(rheap-8,bytes(hi))
                                re.mem_write(outer-8,bytes(ti));re.mem_write(child-8,bytes(ci))
                                tail_trace.clear()
                                re.reg_write(UC_ARM64_REG_X0,outer);re.reg_write(UC_ARM64_REG_SP,rsp)
                                re.reg_write(UC_ARM64_REG_X30,rstop);re.emu_start(tail_va,rstop,count=32768)
                                assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                                want=[("first_helper",outer),("lock",outer+0x188)]
                                if child_present:want.extend([("first_helper",child),("lock",child+0x188),("unlock",child+0x188)])
                                want.append(("unlock",outer+0x188))
                                if resource_present:
                                    arg=rheap+0x420
                                    want.extend([("lookup",arg),("lock",lock_obj),("match",arg),("unlock",lock_obj),("release",arg),("match",arg)])
                                    if locking:want.append(("lock",robj+0xb0))
                                    want.append(("recycle",node))
                                    if locking:want.append(("unlock",robj+0xb0))
                                want.extend([("lock",outer+0x188),("unlock",outer+0x188)])
                                if member_present:want.append(("member_virtual",member))
                                want.append(("sync_teardown",outer+0x168))
                                assert tail_trace==want,(locking,child_present,resource_present,member_present,tail_trace,want)
                                assert bytes(re.mem_read(outer-8,0x210))==bytes(et)
                                assert bytes(re.mem_read(child-8,0x210))==bytes(ci)
                                assert bytes(re.mem_read(robj-8,0x210))==bytes(eo)
                                assert bytes(re.mem_read(rheap-8,0x1010))==bytes(eh)
                                tail_cases.append({"locking":bool(locking),"child_present":child_present,
                                    "resource_present":resource_present,"member_present":member_present,
                                    "original_tail_returned":True,"complete_memory_verified":True,
                                    "trace":[[k,hex(v)] for k,v in tail_trace]})
                assert len(tail_cases)==16
                tail_dynamic={"cases":tail_cases,"tail_target":hex(tail_va),"tail_vptr":hex(tail_vptr),
                    "native_first_helper_recursive_state_zero_verified":True,
                    "native_resource_recycle_verified":True,"member_virtual_fixture":True,
                    "sync_teardown_fixture":True,"lock_import_fixture":True,
                    "nonempty_cleanup_list_verified":False,"active_child_state_verified":False,
                    "production_ownership_verified":False,"promotion_authorized":False}
                # Native nonempty intrusive list removal, including the
                # receiver recovered from the signed node offset. Virtual
                # member teardown is still an explicitly traced fixture.
                list_objects=[rf+0xd000,rf+0xd400,rf+0xd800]
                list_stub=rf+0xc300
                eptr(member_vtable+0x18,list_stub)
                list_dispatch=[]
                def tail_list_boundary(uc,addr,size,user):
                    receiver=uc.reg_read(UC_ARM64_REG_X0)
                    assert receiver in list_objects
                    count=struct.unpack("<I",bytes(uc.mem_read(outer+0x60,4)))[0]
                    list_dispatch.append((receiver,count))
                    tail_trace.append(("list_virtual",receiver))
                    uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                re.hook_add(unicorn.UC_HOOK_CODE,tail_list_boundary,begin=list_stub,end=list_stub)
                list_cases=[]
                for count in (1,2,3):
                    for offset in (0x20,0x40):
                        for member_present in (False,True):
                            ti=bytearray(0x210);ti[:8]=ti[-8:]=bytes([0xa5])*8
                            sentinel=outer+0x50
                            nodes=[obj+offset for obj in list_objects[:count]]
                            struct.pack_into("<QQ",ti,8+0x50,nodes[0],nodes[-1])
                            struct.pack_into("<Ii",ti,8+0x60,count,offset)
                            struct.pack_into("<Q",ti,8+0x68,outer+0x68)
                            struct.pack_into("<Q",ti,8+0xa0,member if member_present else 0)
                            expected=bytearray(ti)
                            struct.pack_into("<Q",expected,8,tail_vptr)
                            struct.pack_into("<QQ",expected,8+0x50,sentinel,sentinel)
                            struct.pack_into("<I",expected,8+0x60,0)
                            if member_present:struct.pack_into("<Q",expected,8+0xa0,0)
                            expected_members=[]
                            for j,obj in enumerate(list_objects):
                                mi=bytearray([0x5a])*0x110
                                struct.pack_into("<Q",mi,8,member_vtable)
                                if j<count:
                                    struct.pack_into("<QQ",mi,8+offset,nodes[j+1] if j+1<count else sentinel,
                                        nodes[j-1] if j else sentinel)
                                re.mem_write(obj-8,bytes(mi))
                                if j<count:struct.pack_into("<QQ",mi,8+offset,0,0)
                                expected_members.append(bytes(mi))
                            re.mem_write(outer-8,bytes(ti))
                            tail_trace.clear();list_dispatch.clear()
                            re.reg_write(UC_ARM64_REG_X0,outer);re.reg_write(UC_ARM64_REG_SP,rsp)
                            re.reg_write(UC_ARM64_REG_X30,rstop)
                            re.emu_start(tail_va,rstop,count=32768)
                            assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                            want=[("first_helper",outer),("lock",outer+0x188),("unlock",outer+0x188),("lock",outer+0x188)]
                            want.extend(("list_virtual",obj) for obj in list_objects[:count])
                            want.append(("unlock",outer+0x188))
                            if member_present:want.append(("member_virtual",member))
                            want.append(("sync_teardown",outer+0x168))
                            assert tail_trace==want,(count,offset,member_present,tail_trace,want)
                            assert list_dispatch==[(obj,count-j-1) for j,obj in enumerate(list_objects[:count])]
                            assert bytes(re.mem_read(outer-8,0x210))==bytes(expected)
                            for obj,mi in zip(list_objects,expected_members):
                                assert bytes(re.mem_read(obj-8,len(mi)))==mi
                            list_cases.append({"initial_count":count,"intrusive_offset":offset,
                                "member_present":member_present,"final_count":0,
                                "virtual_dispatch_order":[hex(obj) for obj,_ in list_dispatch],
                                "count_at_dispatch":[n for _,n in list_dispatch],
                                "sentinel_restored":True,"all_memory_verified":True})
                assert len(list_cases)==12
                active_state_cfg=reachable(0x03868eb8,0x03869200)
                active_state_sites={int(r["va"],16) for r in active_state_cfg["instructions"]}
                assert {0x03868ed4,0x03868ee4,0x03868ef0,0x03868ef8,0x03868f00}<=active_state_sites
                list_proof={"cases":list_cases,"native_intrusive_unlink_verified":True,
                    "receiver_offset_verified":True,"list_count_before_virtual_dispatch_verified":True,
                    "virtual_teardown_fixture":True,"sync_teardown_fixture":True,
                    "active_state_cfg":active_state_cfg,"active_state_dynamic_verified":False,
                    "production_ownership_verified":False,"promotion_authorized":False}
                # Exercise the actual state transition via the recursive
                # helper's tail branch. Model only the unresolved virtual
                # callbacks, parent notification functions and lock imports.
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM);rpages=set()
                re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                for graph in (tail_first,active_state_cfg):
                    for ins in graph["instructions"]:rmap(int(ins["va"],16))
                parent_notify=bl_target(0x03868f14);alternate_notify=bl_target(0x03869034)
                assert parent_notify==0x03869930 and alternate_notify==0x0386af30
                notify_graphs=[reachable(v,v+0x1000) for v in (parent_notify,alternate_notify)]
                for v in (parent_notify,alternate_notify,lock_enter,lock_exit):rmap(v)
                parent=rf+0xd000;state_vtable=rf+0xc100;state_cb80=rf+0xc200;state_cb88=rf+0xc300
                eptr(state_vtable+0x80,state_cb80);eptr(state_vtable+0x88,state_cb88)
                state_trace=[]
                def state_boundary(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1)
                    if addr==0x03868eb8:
                        assert x0==outer;state_trace.append("transition");return
                    if addr in (state_cb80,state_cb88):
                        assert x0==outer
                        state_trace.append("v80" if addr==state_cb80 else "v88")
                    elif addr in (parent_notify,alternate_notify):
                        assert x0==parent and x1==outer
                        state_trace.append("primary_notify" if addr==parent_notify else "alternate_notify")
                    else:
                        assert addr in (lock_enter,lock_exit)
                        assert x0 in (outer+0x188,parent+0x188,parent+0xf0)
                        state_trace.append(("lock" if addr==lock_enter else "unlock",x0))
                    uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                for v in (0x03868eb8,state_cb80,state_cb88,parent_notify,alternate_notify,lock_enter,lock_exit):
                    re.hook_add(unicorn.UC_HOOK_CODE,state_boundary,begin=v,end=v)
                state_cases=[]
                # Include both direct entry and recursive helper entry,
                # with parent, alternate owner, or no owner.
                for via_helper in (False,True):
                    for initial_state in (0,4,5,6,7,8):
                        for owner in (("none","primary","alternate") if initial_state in (5,7) else ("none",)):
                            for off in ((0x20,0x30) if owner!="none" else (0x20,)):
                                si=bytearray(0x210);pi=bytearray(0x210)
                                si[:8]=si[-8:]=bytes([0xa5])*8;pi[:8]=pi[-8:]=bytes([0xa5])*8
                                struct.pack_into("<Q",si,8,state_vtable)
                                struct.pack_into("<Q",si,8+0x68,outer+0x68)
                                struct.pack_into("<I",si,8+0xa8,initial_state)
                                si[8+0x164]=0x7f
                                lock_offset=0x188 if owner=="primary" else 0xf0
                                count_offset=0x78 if owner=="primary" else 0x68
                                node_offset=0x7c if owner=="primary" else 0x6c
                                # Separate synthetic sentinel avoids overlapping
                                # the parent's count or offset fields.
                                sentinel=parent+0x100;node=outer+off
                                if owner!="none":
                                    struct.pack_into("<Q",si,8+(0x48 if owner=="primary" else 0x98),parent)
                                    struct.pack_into("<QQ",si,8+off,sentinel,sentinel)
                                    struct.pack_into("<QQ",pi,8+0x100,node,node)
                                    struct.pack_into("<Ii",pi,8+count_offset,1,off)
                                es=bytearray(si);ep=bytearray(pi)
                                active=initial_state in (5,6,7)
                                executes_transition=active or not via_helper
                                final_state={5:2,6:3,7:8}.get(initial_state,initial_state)
                                want=[]
                                if via_helper:want.extend([("lock",outer+0x188),("unlock",outer+0x188)])
                                if executes_transition:
                                    want.extend(["transition","v80","v88"])
                                    es[8+0x164]=0
                                    struct.pack_into("<I",es,8+0xa8,final_state)
                                    if owner!="none":
                                        if owner=="primary":want.append("primary_notify")
                                        want.extend([("lock",parent+lock_offset),("unlock",parent+lock_offset)])
                                        if owner=="alternate":want.append("alternate_notify")
                                        struct.pack_into("<QQ",es,8+off,0,0)
                                        struct.pack_into("<QQ",ep,8+0x100,sentinel,sentinel)
                                        struct.pack_into("<I",ep,8+count_offset,0)
                                re.mem_write(outer-8,bytes(si));re.mem_write(parent-8,bytes(pi))
                                state_trace.clear()
                                re.reg_write(UC_ARM64_REG_X0,outer);re.reg_write(UC_ARM64_REG_SP,rsp)
                                re.reg_write(UC_ARM64_REG_X30,rstop)
                                re.emu_start(0x03868800 if via_helper else 0x03868eb8,rstop,count=32768)
                                assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                                assert state_trace==want,(via_helper,initial_state,owner,off,state_trace,want)
                                assert bytes(re.mem_read(outer-8,0x210))==bytes(es),(initial_state,owner,"object")
                                assert bytes(re.mem_read(parent-8,0x210))==bytes(ep),(initial_state,owner,"parent")
                                state_cases.append({"via_recursive_helper":via_helper,"initial_state":initial_state,
                                    "final_state":final_state,"owner":owner,"intrusive_offset":off,
                                    "transition_executed":executes_transition,"memory_verified":True,
                                    "trace":[list(v) if isinstance(v,tuple) else v for v in state_trace]})
                assert len(state_cases)==28
                state_proof={"cases":state_cases,"native_state_transition_executed":True,
                    "recursive_helper_tail_transfer_verified":True,"primary_alternate_unlink_verified":True,
                    "virtual_callback_fixture":True,"parent_notification_fixture":True,"lock_import_fixture":True,
                    "notification_cfgs":notify_graphs,"production_ownership_verified":False,"promotion_authorized":False}
                # Recover and execute both original owner notification
                # functions, with independent list membership and predicate
                # outcomes. The shared predicate is the only internal fixture.
                notification_predicate=bl_target(0x03869964)
                assert notification_predicate==0x03869ae0
                assert bl_target(0x038699f4)==notification_predicate
                assert bl_target(0x0386af64)==notification_predicate
                assert bl_target(0x0386aff4)==notification_predicate
                predicate_cfg=reachable(notification_predicate,notification_predicate+0x1000)
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM);rpages=set()
                re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                for graph in notify_graphs:
                    assert len(graph["instructions"])==88
                    for ins in graph["instructions"]:rmap(int(ins["va"],16))
                for v in (notification_predicate,lock_enter,lock_exit):rmap(v)
                notify_trace=[];notify_mode=[0,0];notify_lock=[0]
                def notify_boundary(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1)
                    if addr==notification_predicate:
                        assert x0==outer and x1 in (0,1)
                        notify_trace.append(("predicate",x1))
                        uc.reg_write(UC_ARM64_REG_X0,notify_mode[x1])
                    else:
                        assert addr in (lock_enter,lock_exit) and x0==notify_lock[0]
                        notify_trace.append(("lock" if addr==lock_enter else "unlock",x0))
                    uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                for v in (notification_predicate,lock_enter,lock_exit):
                    re.hook_add(unicorn.UC_HOOK_CODE,notify_boundary,begin=v,end=v)
                notify_cases=[]
                other=rf+0xd400
                scenarios_notify=("disabled","empty","miss","hit","hit_after_other")
                for target,head,lockoff in ((parent_notify,0x128,0x188),(alternate_notify,0x70,0xf0)):
                    for scenario0 in scenarios_notify:
                        for scenario1 in scenarios_notify:
                            si=bytearray(0x210);pi=bytearray(0x210);oi=bytearray(0x210)
                            for img in (si,pi,oi):img[:8]=img[-8:]=bytes([0xa5])*8
                            es=bytearray(si);ep=bytearray(pi);eo=bytearray(oi)
                            removed=[]
                            for idx,scenario in enumerate((scenario0,scenario1)):
                                base=head+idx*0x18;sentinel=parent+base
                                offset=0x10 if idx==0 else 0x18
                                own_off=0xb0+idx*0x38+offset
                                other_off=0x40+idx*0x30
                                own_node=outer+own_off;other_node=other+other_off
                                nodes=([own_node] if scenario in ("disabled","hit") else
                                    [other_node,own_node] if scenario=="hit_after_other" else
                                    [other_node] if scenario=="miss" else [])
                                def put_links(img,off,forward,backward):
                                    struct.pack_into("<QQ",img,8+off,forward,backward)
                                def install_list(pimage,simage,oimage,entries):
                                    put_links(pimage,base,entries[-1] if entries else sentinel,entries[0] if entries else sentinel)
                                    struct.pack_into("<Ii",pimage,8+base+0x10,len(entries),offset)
                                    for j,node in enumerate(entries):
                                        image,off=(simage,own_off) if node==own_node else (oimage,other_off)
                                        put_links(image,off,entries[j-1] if j else sentinel,
                                            entries[j+1] if j+1<len(entries) else sentinel)
                                install_list(pi,si,oi,nodes)
                                install_list(ep,es,eo,nodes)
                                if scenario in ("hit","hit_after_other"):
                                    put_links(es,own_off,0,0)
                                    install_list(ep,es,eo,[v for v in nodes if v!=own_node])
                                    removed.append(idx)
                            re.mem_write(outer-8,bytes(si));re.mem_write(parent-8,bytes(pi))
                            re.mem_write(other-8,bytes(oi))
                            notify_mode[:]=[int(scenario0!="disabled"),int(scenario1!="disabled")]
                            notify_lock[0]=parent+lockoff;notify_trace.clear()
                            re.reg_write(UC_ARM64_REG_X0,parent);re.reg_write(UC_ARM64_REG_X1,outer)
                            re.reg_write(UC_ARM64_REG_SP,rsp);re.reg_write(UC_ARM64_REG_X30,rstop)
                            re.emu_start(target,rstop,count=8192)
                            assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                            assert notify_trace==[("lock",parent+lockoff),("predicate",0),("predicate",1),("unlock",parent+lockoff)]
                            assert bytes(re.mem_read(outer-8,0x210))==bytes(es),(hex(target),scenario0,scenario1,"child")
                            assert bytes(re.mem_read(parent-8,0x210))==bytes(ep),(hex(target),scenario0,scenario1,"owner")
                            assert bytes(re.mem_read(other-8,0x210))==bytes(eo),(hex(target),scenario0,scenario1,"other")
                            notify_cases.append({"entry":hex(target),"list0":scenario0,"list1":scenario1,
                                "removed_groups":removed,"complete_memory_verified":True})
                assert len(notify_cases)==50
                notify_proof={"cases":notify_cases,"native_notification_functions_executed":True,
                    "two_list_membership_and_unlink_verified":True,"predicate_fixture":True,
                    "predicate_target":hex(notification_predicate),"predicate_cfg":predicate_cfg,
                    "lock_import_fixture":True,"production_ownership_verified":False,"promotion_authorized":False}
                # Execute the shared recursive predicate without substituting
                # the state-bit test. Check early exits and nested traversal.
                assert len(predicate_cfg["instructions"])==49
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM);rpages=set()
                re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                for graph in (predicate_cfg,*notify_graphs):
                    for ins in graph["instructions"]:rmap(int(ins["va"],16))
                for v in (lock_enter,lock_exit):rmap(v)
                pred_nodes=[outer,rf+0xc400,rf+0xc800,rf+0xcc00]
                pred_trace=[]
                def pred_boundary(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0)
                    if addr==notification_predicate:
                        assert x0 in pred_nodes
                        pred_trace.append(("visit",x0,uc.reg_read(UC_ARM64_REG_X1)))
                    else:
                        assert addr in (lock_enter,lock_exit)
                        assert x0 in [n+0x188 for n in pred_nodes]+[parent+0x188,parent+0xf0]
                        pred_trace.append(("lock" if addr==lock_enter else "unlock",x0))
                        uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                for v in (notification_predicate,lock_enter,lock_exit):
                    re.hook_add(unicorn.UC_HOOK_CODE,pred_boundary,begin=v,end=v)
                def pred_images(masks,children,off):
                    imgs=[bytearray(0x210) for _ in pred_nodes]
                    for j,img in enumerate(imgs):
                        img[:8]=img[-8:]=bytes([0xa5])*8
                        struct.pack_into("<I",img,8+0x120,masks[j])
                        sentinel=pred_nodes[j]+0x50
                        struct.pack_into("<QQIi",img,8+0x50,sentinel,sentinel,0,off)
                    for j,child_indices in children.items():
                        sentinel=pred_nodes[j]+0x50
                        nodes=[pred_nodes[k]+off for k in child_indices]
                        struct.pack_into("<QQIi",imgs[j],8+0x50,nodes[-1] if nodes else sentinel,
                            nodes[0] if nodes else sentinel,len(nodes),off)
                        for k,c in enumerate(child_indices):
                            struct.pack_into("<QQ",imgs[c],8+off,nodes[k-1] if k else sentinel,
                                nodes[k+1] if k+1<len(nodes) else sentinel)
                    return imgs
                pred_cases=[]
                for bit in (0,1,7,31):
                    for off in (0x20,0x30):
                        for label,marked,children,visits in (
                            ("self",0,{0:[1,2]},[0]),
                            ("empty",-1,{},[0]),
                            ("first_child",1,{0:[1,2]},[0,1]),
                            ("later_child",2,{0:[1,2]},[0,1,2]),
                            ("all_miss",-1,{0:[1,2]},[0,1,2]),
                            ("grandchild",3,{0:[1,2],1:[3]},[0,1,3]),
                            ("deep_miss",-1,{0:[1,2],1:[3]},[0,1,3,2])):
                            masks=[0]*4
                            if marked>=0:masks[marked]=1<<bit
                            imgs=pred_images(masks,children,off)
                            for node,img in zip(pred_nodes,imgs):re.mem_write(node-8,bytes(img))
                            pred_trace.clear()
                            re.reg_write(UC_ARM64_REG_X0,outer);re.reg_write(UC_ARM64_REG_X1,bit)
                            re.reg_write(UC_ARM64_REG_SP,rsp);re.reg_write(UC_ARM64_REG_X30,rstop)
                            re.emu_start(notification_predicate,rstop,count=8192)
                            assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                            assert re.reg_read(UC_ARM64_REG_X0)==int(marked>=0)
                            assert [pred_nodes.index(t[1]) for t in pred_trace if t[0]=="visit"]==visits
                            def expected_pred_trace(j):
                                want=[("visit",pred_nodes[j],bit)]
                                if masks[j]&(1<<bit):return want,True
                                want.append(("lock",pred_nodes[j]+0x188))
                                hit=False
                                for k in children.get(j,[]):
                                    sub,hit=expected_pred_trace(k);want.extend(sub)
                                    if hit:break
                                want.append(("unlock",pred_nodes[j]+0x188))
                                return want,hit
                            assert pred_trace==expected_pred_trace(0)[0],(bit,off,label,pred_trace)
                            for node,img in zip(pred_nodes,imgs):
                                assert bytes(re.mem_read(node-8,0x210))==bytes(img)
                            pred_cases.append({"bit":bit,"intrusive_offset":off,"case":label,
                                "result":int(marked>=0),"visited_nodes":visits,"memory_verified":True})
                assert len(pred_cases)==56
                # Join both native owner notifications to the predicate.
                # State may be present on the object or on its descendant.
                notify_native_cases=[]
                for target,head,lockoff in ((parent_notify,0x128,0x188),(alternate_notify,0x70,0xf0)):
                    for mask in (0,1,2,3):
                        for descendant in (False,True):
                            imgs=pred_images([0,mask,0,0] if descendant else [mask,0,0,0],
                                {0:[1]} if descendant else {},0x20)
                            pi=bytearray(0x210);pi[:8]=pi[-8:]=bytes([0xa5])*8
                            expected=bytearray(pi);es=[bytearray(img) for img in imgs]
                            for idx in (0,1):
                                base=head+idx*0x18;sentinel=parent+base
                                offset=0x10;own_off=0xb0+idx*0x38+offset;own_node=outer+own_off
                                struct.pack_into("<QQIi",pi,8+base,own_node,own_node,1,offset)
                                struct.pack_into("<QQ",imgs[0],8+own_off,sentinel,sentinel)
                                if mask&(1<<idx):
                                    struct.pack_into("<QQIi",expected,8+base,sentinel,sentinel,0,offset)
                                    struct.pack_into("<QQ",es[0],8+own_off,0,0)
                                else:
                                    struct.pack_into("<QQIi",expected,8+base,own_node,own_node,1,offset)
                                    struct.pack_into("<QQ",es[0],8+own_off,sentinel,sentinel)
                            for node,img in zip(pred_nodes,imgs):re.mem_write(node-8,bytes(img))
                            re.mem_write(parent-8,bytes(pi));pred_trace.clear()
                            re.reg_write(UC_ARM64_REG_X0,parent);re.reg_write(UC_ARM64_REG_X1,outer)
                            re.reg_write(UC_ARM64_REG_SP,rsp);re.reg_write(UC_ARM64_REG_X30,rstop)
                            re.emu_start(target,rstop,count=8192)
                            assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                            assert pred_trace[0]==("lock",parent+lockoff) and pred_trace[-1]==("unlock",parent+lockoff)
                            assert [t[2] for t in pred_trace if t[0]=="visit" and t[1]==outer]==[0,1]
                            assert bytes(re.mem_read(parent-8,0x210))==bytes(expected)
                            for node,img in zip(pred_nodes,es):assert bytes(re.mem_read(node-8,0x210))==bytes(img)
                            notify_native_cases.append({"entry":hex(target),"mask":mask,"descendant":descendant,
                                "removed_groups":[idx for idx in (0,1) if mask&(1<<idx)],"memory_verified":True})
                assert len(notify_native_cases)==16
                pred_proof={"direct_cases":pred_cases,"joined_cases":notify_native_cases,
                    "native_recursive_predicate_executed":True,"native_notification_predicate_same_execution":True,
                    "predicate_adapter_calls":0,"lock_import_fixture":True,
                    "production_ownership_verified":False,"promotion_authorized":False}
                # Join lifecycle transition, both owner notification functions
                # and the shared recursive predicate in one native execution.
                # The lifecycle virtual callbacks and synchronization imports
                # are the only fixture boundaries in this test.
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM);rpages=set()
                re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                for graph in (active_state_cfg,tail_first,predicate_cfg,*notify_graphs):
                    for ins in graph["instructions"]:rmap(int(ins["va"],16))
                for v in (lock_enter,lock_exit):rmap(v)
                state_vtable=rf+0xc100;state_cb80=rf+0xc200;state_cb88=rf+0xc300
                eptr(state_vtable+0x80,state_cb80);eptr(state_vtable+0x88,state_cb88)
                joined_state_trace=[]
                def joined_state_boundary(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1)
                    if addr in (state_cb80,state_cb88):
                        assert x0==outer
                        joined_state_trace.append(("v80" if addr==state_cb80 else "v88",x0))
                        uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                    elif addr in (lock_enter,lock_exit):
                        assert x0 in (outer+0x188,parent+0x188,parent+0xf0,pred_nodes[1]+0x188)
                        joined_state_trace.append(("lock" if addr==lock_enter else "unlock",x0))
                        uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                    elif addr in (parent_notify,alternate_notify):
                        assert x0==parent and x1==outer
                        joined_state_trace.append(("notify",addr))
                    elif addr==notification_predicate:
                        assert x0 in pred_nodes[:2] and x1 in (0,1)
                        joined_state_trace.append(("predicate",x0,x1))
                    else:
                        assert addr==0x03868eb8 and x0==outer
                        joined_state_trace.append(("transition",x0))
                for v in (state_cb80,state_cb88,lock_enter,lock_exit,parent_notify,alternate_notify,
                          notification_predicate,0x03868eb8):
                    re.hook_add(unicorn.UC_HOOK_CODE,joined_state_boundary,begin=v,end=v)
                joined_state_cases=[]
                for initial_state in (5,7):
                    for primary in (False,True):
                        for mask in (0,1,2,3):
                            for descendant in (False,True):
                                imgs=pred_images([0,mask,0,0] if descendant else [mask,0,0,0],
                                    {0:[1]} if descendant else {},0x20)
                                si=imgs[0];pi=bytearray(0x210);pi[:8]=pi[-8:]=bytes([0xa5])*8
                                struct.pack_into("<Q",si,8,state_vtable)
                                struct.pack_into("<I",si,8+0xa8,initial_state)
                                si[8+0x164]=0x7f
                                struct.pack_into("<Q",si,8+(0x48 if primary else 0x98),parent)
                                # Owner membership link is independent of the
                                # child hierarchy and both notification links.
                                off=0x30;sentinel=parent+0x100;member_node=outer+off
                                countoff=0x78 if primary else 0x68
                                lockoff=0x188 if primary else 0xf0
                                head=0x128 if primary else 0x70
                                struct.pack_into("<QQ",si,8+off,sentinel,sentinel)
                                struct.pack_into("<QQ",pi,8+0x100,member_node,member_node)
                                struct.pack_into("<Ii",pi,8+countoff,1,off)
                                es=[bytearray(img) for img in imgs];ep=bytearray(pi)
                                struct.pack_into("<I",es[0],8+0xa8,2 if initial_state==5 else 8)
                                es[0][8+0x164]=0
                                struct.pack_into("<QQ",es[0],8+off,0,0)
                                struct.pack_into("<QQ",ep,8+0x100,sentinel,sentinel)
                                struct.pack_into("<I",ep,8+countoff,0)
                                for idx in (0,1):
                                    base=head+idx*0x18;ls=parent+base
                                    own_off=0xb0+idx*0x38+0x10;own_node=outer+own_off
                                    struct.pack_into("<QQIi",pi,8+base,own_node,own_node,1,0x10)
                                    struct.pack_into("<QQ",si,8+own_off,ls,ls)
                                    if mask&(1<<idx):
                                        struct.pack_into("<QQIi",ep,8+base,ls,ls,0,0x10)
                                        struct.pack_into("<QQ",es[0],8+own_off,0,0)
                                    else:
                                        struct.pack_into("<QQIi",ep,8+base,own_node,own_node,1,0x10)
                                        struct.pack_into("<QQ",es[0],8+own_off,ls,ls)
                                for node,img in zip(pred_nodes,imgs):re.mem_write(node-8,bytes(img))
                                re.mem_write(parent-8,bytes(pi));joined_state_trace.clear()
                                re.reg_write(UC_ARM64_REG_X0,outer);re.reg_write(UC_ARM64_REG_SP,rsp)
                                re.reg_write(UC_ARM64_REG_X30,rstop)
                                re.emu_start(0x03868eb8,rstop,count=32768)
                                assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                                target=parent_notify if primary else alternate_notify
                                notify_expected=[("notify",target),("lock",parent+lockoff)]
                                for idx in (0,1):
                                    notify_expected.append(("predicate",outer,idx))
                                    if descendant or not mask&(1<<idx):
                                        notify_expected.append(("lock",outer+0x188))
                                        if descendant:
                                            notify_expected.append(("predicate",pred_nodes[1],idx))
                                            if not mask&(1<<idx):
                                                notify_expected.extend([("lock",pred_nodes[1]+0x188),
                                                    ("unlock",pred_nodes[1]+0x188)])
                                        notify_expected.append(("unlock",outer+0x188))
                                notify_expected.append(("unlock",parent+lockoff))
                                unlink_expected=[("lock",parent+lockoff),("unlock",parent+lockoff)]
                                want=[("transition",outer),("v80",outer),("v88",outer)]
                                want.extend(notify_expected+unlink_expected if primary else unlink_expected+notify_expected)
                                assert joined_state_trace==want,(initial_state,primary,mask,descendant,joined_state_trace,want)
                                assert bytes(re.mem_read(parent-8,0x210))==bytes(ep)
                                for node,img in zip(pred_nodes,es):
                                    assert bytes(re.mem_read(node-8,0x210))==bytes(img)
                                joined_state_cases.append({"initial_state":initial_state,"final_state":2 if initial_state==5 else 8,
                                    "primary_owner":primary,"mask":mask,"descendant":descendant,
                                    "removed_notification_groups":[idx for idx in (0,1) if mask&(1<<idx)],
                                    "native_trace":[list(t) for t in joined_state_trace],
                                    "complete_memory_verified":True})
                assert len(joined_state_cases)==32
                joined_state_proof={"cases":joined_state_cases,
                    "native_state_notification_predicate_same_execution":True,
                    "notification_adapter_calls":0,"predicate_adapter_calls":0,
                    "virtual_callback_fixture":True,"lock_import_fixture":True,
                    "production_ownership_verified":False,"promotion_authorized":False}
                # One original outer entry -> tail destructor -> RET.
                # Combine three resource slots, nonempty intrusive list and
                # both member calls; keep unresolved virtual/lock boundaries
                # explicit rather than asserting production ownership.
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM);rpages=set()
                re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                joined_sync_cfg=reachable(tail_sync,tail_sync+0x1000)
                joined_sync_import=bl_target(0x038e1aa4)
                joined_sync_first=materialized(0x038e1a94,0x038e1a98)
                joined_sync_final=materialized(0x038e1aa8,0x038e1aac)+16
                joined_sync_owner=rf+0xe000
                for graph in (joined_sync_cfg,entry_graph,first_graph,helper_cfg,tail_cfg,tail_first,
                              manager_cfg,recycle_cfg,release_body_cfg,derived_proof["match_cfg"]):
                    for ins in graph["instructions"]:rmap(int(ins["va"],16))
                for va in (release_va,derived_vptr+0x38,derived_vptr+0x88,lock_enter,lock_exit,
                           manager_got,tls_got,first_got,*outer_got,tail_sync,joined_sync_import):rmap(va)
                re.mem_map(global_page,4096,UC_PROT_READ|UC_PROT_WRITE)
                eptr(derived_vptr+0x38,release_va);eptr(derived_vptr+0x88,match_va)
                eptr(manager_got,clean_cell);eptr(clean_cell,clean_manager)
                eptr(tls_got,clean_tls);eptr(clean_tls,0)
                eptr(first_got,first_cell);eptr(first_cell,0)
                for g,v in zip(outer_got,outer_vptrs):eptr(g,v-16)
                re.mem_write(list_a,struct.pack("<IIQ",1,1,clean_array))
                eptr(clean_array,robj);re.mem_write(list_b,struct.pack("<IIQ",0,0,0))
                eptr(member,member_vtable);eptr(member_vtable+8,member_stub)
                eptr(member_vtable+0x18,list_stub)
                complete_trace=[]
                def complete_boundary(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1)
                    if addr in (lock_enter,lock_exit):
                        assert x0 in (outer+0x188,robj+0xb0,lock_obj,joined_sync_owner+0xb0)
                        complete_trace.append(("lock" if addr==lock_enter else "unlock",x0))
                    elif addr==member_stub:
                        assert x0==member;complete_trace.append(("member_virtual",x0))
                    elif addr==list_stub:
                        assert x0 in list_objects
                        n=struct.unpack("<I",bytes(uc.mem_read(outer+0x60,4)))[0]
                        complete_trace.append(("list_virtual",x0,n))
                    elif addr==tail_sync:
                        assert x0==outer+0x168;complete_trace.append(("sync_teardown",x0));return
                    elif addr==joined_sync_import:
                        assert x0==outer+0x188
                        assert struct.unpack("<Q",bytes(uc.mem_read(outer+0x168,8)))[0]==joined_sync_first
                        complete_trace.append(("external_destroy",x0))
                    else:
                        if addr==lookup_boundary:
                            assert x0==clean_manager;complete_trace.append(("lookup",x1))
                        elif addr in (match_va,release_va,recycle_va):
                            assert x0==robj
                            complete_trace.append(({match_va:"match",release_va:"release",recycle_va:"recycle"}[addr],x1))
                        else:
                            labels={entry_va:"entry",0x03407504:"first_helper",cleanup_helper:"cleanup",
                                tail_va:"tail",0x03868800:"tail_first"}
                            assert addr in labels
                            complete_trace.append((labels[addr],x0))
                        return
                    uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                for va in (lock_enter,lock_exit,member_stub,list_stub,tail_sync,joined_sync_import,lookup_boundary,
                           match_va,release_va,recycle_va,entry_va,0x03407504,cleanup_helper,tail_va,0x03868800):
                    re.hook_add(unicorn.UC_HOOK_CODE,complete_boundary,begin=va,end=va)
                complete_cases=[]
                for sync_state in (0,1,joined_sync_owner):
                    for locking in (0,1):
                        for inner_resources in (False,True):
                            for tail_resource in (False,True):
                                for members in (False,True):
                                    for list_count in (0,2):
                                        oi=bytearray(0x210);hi=bytearray(0x1010);xi=bytearray(0x1a10)
                                        for img in (oi,hi,xi):img[:8]=img[-8:]=bytes([0xa5])*8
                                        struct.pack_into("<Q",oi,8,derived_vptr)
                                        struct.pack_into("<QQ",oi,8+0x30,rheap,0x1000)
                                        struct.pack_into("<Q",oi,8+0x50,robj+0x48)
                                        struct.pack_into("<I",oi,8+0xd0,0x12340000|locking);oi[8+0xd5]=1
                                        write_list(oi,hi,())
                                        allocated=([0x400,0x4a0] if inner_resources else [])+([0x540] if tail_resource else [])
                                        used=robj+0xf0;nodes=[rheap+off for off in allocated]
                                        struct.pack_into("<QQ",oi,8+0xf0,nodes[-1] if nodes else used,nodes[0] if nodes else used)
                                        struct.pack_into("<I",oi,8+0x100,len(nodes))
                                        for j,off in enumerate(allocated):
                                            struct.pack_into("<QQ",hi,8+off,nodes[j-1] if j else used,nodes[j+1] if j+1<len(nodes) else used)
                                            struct.pack_into("<H",hi,8+off+0x10,0x1234)
                                            struct.pack_into("<Q",hi,8+off+0x18,0x80)
                                        struct.pack_into("<I",xi,8+0x193c,0x12345678)
                                        struct.pack_into("<Q",xi,8+0x1a8+0x40,rheap+0x428 if inner_resources else 0)
                                        struct.pack_into("<Q",xi,8+0x1a8+0x30,rheap+0x4c0 if inner_resources else 0)
                                        struct.pack_into("<Q",xi,8+0x208,member if members else 0)
                                        struct.pack_into("<Q",xi,8+0xa0,member if members else 0)
                                        struct.pack_into("<Q",xi,8+0x10,rheap+0x560 if tail_resource else 0)
                                        struct.pack_into("<I",xi,8+8,0x12345678)
                                        struct.pack_into("<Q",xi,8+0x68,outer+0x68)
                                        sentinel=outer+0x50;off=0x20
                                        list_nodes=[v+off for v in list_objects[:list_count]]
                                        struct.pack_into("<QQIi",xi,8+0x50,list_nodes[0] if list_nodes else sentinel,
                                            list_nodes[-1] if list_nodes else sentinel,list_count,off)
                                        expected_list=[]
                                        for j,obj in enumerate(list_objects):
                                            mi=bytearray([0x5a])*0x110
                                            struct.pack_into("<Q",mi,8,member_vtable)
                                            if j<list_count:struct.pack_into("<QQ",mi,8+off,
                                                list_nodes[j+1] if j+1<list_count else sentinel,list_nodes[j-1] if j else sentinel)
                                            re.mem_write(obj-8,bytes(mi))
                                            if j<list_count:struct.pack_into("<QQ",mi,8+off,0,0)
                                            expected_list.append(bytes(mi))
                                        # Embedded synchronization object at +0x168.
                                        yi=bytearray(0x210);yi[:8]=yi[-8:]=bytes([0xa5])*8
                                        struct.pack_into("<Q",xi,8+0x170,sync_state)
                                        struct.pack_into("<II",yi,8+0x80,1,0x10)
                                        struct.pack_into("<I",yi,8+0xd0,locking)
                                        sync_node=outer+0x178;sync_sentinel=joined_sync_owner+0x100
                                        if sync_state==joined_sync_owner:
                                            struct.pack_into("<QQ",xi,8+0x178,sync_sentinel,sync_sentinel)
                                            struct.pack_into("<QQ",yi,8+0x100,sync_node,sync_node)
                                        ey=bytearray(yi)
                                        ex=bytearray(xi);eo=bytearray(oi);eh=bytearray(hi)
                                        struct.pack_into("<QQ",ex,8+0x168,joined_sync_final,1)
                                        if sync_state==joined_sync_owner:
                                            struct.pack_into("<QQ",ex,8+0x178,0,0)
                                            struct.pack_into("<QQ",ey,8+0x100,sync_sentinel,sync_sentinel)
                                            struct.pack_into("<I",ey,8+0x80,0)
                                        re.mem_write(joined_sync_owner-8,bytes(yi))
                                        struct.pack_into("<I",ex,8+0x193c,0)
                                        for v in range(0x268,0x1781,0x168):struct.pack_into("<QQ",ex,8+v,*outer_vptrs[:2])
                                        struct.pack_into("<Q",ex,8,tail_vptr)
                                        struct.pack_into("<QQ",ex,8+0x1a8+8,0xffffffff,0xffffffff)
                                        struct.pack_into("<I",ex,8+0x1a8+0x1c,0)
                                        if inner_resources:
                                            for v in (0x30,0x40):struct.pack_into("<Q",ex,8+0x1a8+v,0)
                                            for v in (0x28,0x38):struct.pack_into("<I",ex,8+0x1a8+v,0)
                                        if tail_resource:
                                            struct.pack_into("<Q",ex,8+0x10,0);struct.pack_into("<I",ex,8+8,0)
                                        if members:
                                            struct.pack_into("<Q",ex,8+0x208,0);struct.pack_into("<Q",ex,8+0xa0,0)
                                        struct.pack_into("<QQ",ex,8+0x50,sentinel,sentinel);struct.pack_into("<I",ex,8+0x60,0)
                                        struct.pack_into("<QQ",eo,8+0xf0,used,used);struct.pack_into("<I",eo,8+0x100,0)
                                        for v in allocated:struct.pack_into("<QQ",eh,8+v,0,0)
                                        final_free=[]
                                        if allocated:
                                            v=allocated[0];sz=len(allocated)*0x80+(len(allocated)-1)*0x20
                                            struct.pack_into("<H",eh,8+v+0x10,0xffff)
                                            struct.pack_into("<Q",eh,8+v+0x18,sz);final_free=[(v,sz)]
                                        struct.pack_into("<I",eo,8+0xe8,len(final_free));write_list(eo,eh,final_free)
                                        re.mem_write(robj-8,bytes(oi));re.mem_write(rheap-8,bytes(hi))
                                        re.mem_write(outer-8,bytes(xi));complete_trace.clear()
                                        re.reg_write(UC_ARM64_REG_X0,outer);re.reg_write(UC_ARM64_REG_SP,rsp)
                                        re.reg_write(UC_ARM64_REG_X30,rstop);re.emu_start(entry_va,rstop,count=65536)
                                        assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                                        want=[("entry",outer),("first_helper",outer+0x193c),("cleanup",outer+0x1a8)]
                                        def append_release(v):
                                            arg=rheap+v+0x20
                                            want.extend([("lookup",arg),("lock",lock_obj),("match",arg),("unlock",lock_obj),("release",arg),("match",arg)])
                                            if locking:want.append(("lock",robj+0xb0))
                                            want.append(("recycle",rheap+v))
                                            if locking:want.append(("unlock",robj+0xb0))
                                        if inner_resources:
                                            append_release(0x400);append_release(0x4a0)
                                        if members:want.append(("member_virtual",member))
                                        want.extend([("tail",outer),("tail_first",outer),("lock",outer+0x188),("unlock",outer+0x188)])
                                        if tail_resource:append_release(0x540)
                                        want.append(("lock",outer+0x188))
                                        want.extend(("list_virtual",obj,list_count-j-1) for j,obj in enumerate(list_objects[:list_count]))
                                        want.append(("unlock",outer+0x188))
                                        if members:want.append(("member_virtual",member))
                                        want.extend([("sync_teardown",outer+0x168),("external_destroy",outer+0x188)])
                                        if sync_state==joined_sync_owner and locking:
                                            want.extend([("lock",joined_sync_owner+0xb0),("unlock",joined_sync_owner+0xb0)])
                                        assert complete_trace==want,(locking,inner_resources,tail_resource,members,list_count,complete_trace,want)
                                        assert bytes(re.mem_read(outer-8,len(ex)))==bytes(ex)
                                        assert bytes(re.mem_read(joined_sync_owner-8,len(ey)))==bytes(ey)
                                        assert bytes(re.mem_read(robj-8,0x210))==bytes(eo)
                                        assert bytes(re.mem_read(rheap-8,0x1010))==bytes(eh)
                                        for obj,img in zip(list_objects,expected_list):assert bytes(re.mem_read(obj-8,len(img)))==img
                                        complete_cases.append({"locking":bool(locking),"inner_resources":inner_resources,
                                            "tail_resource":tail_resource,"members":members,"list_count":list_count,
                                            "sync_owner_state":"owned" if sync_state==joined_sync_owner else sync_state,
                                            "native_sync_teardown":True,"native_recycle_calls":len(allocated),"final_free_nodes":final_free,
                                            "original_entry_to_return":True,"complete_memory_verified":True})
                assert len(complete_cases)==96
                complete_proof={"entry":hex(entry_va),"tail":hex(tail_va),"cases":complete_cases,
                    "native_entry_tail_same_execution":True,"native_resource_algorithms_same_execution":True,
                    "first_helper_null_global_fixture":True,"tail_first_state_zero_fixture":True,
                    "virtual_callback_fixture":True,"sync_teardown_fixture":False,"native_sync_teardown_same_execution":True,
                    "external_destroy_import_fixture":True,"lock_import_fixture":True,
                    "production_ownership_verified":False,"promotion_authorized":False}
                # Recover synchronization teardown and exact relocated
                # callback slots without assigning unverified member types.
                sync_cfg=reachable(tail_sync,tail_sync+0x1000)
                callback_inventory=[]
                for vptr in (outer_vptrs[2],tail_vptr,outer_vptrs[0],outer_vptrs[1]):
                    slots=[]
                    for off in (0x8,0x18,0x80,0x88):
                        target=relative(vptr+off)
                        if not isinstance(target,int) or not start<=target<start+len(code):continue
                        va=BASE+target
                        slots.append({"slot":hex(off),"target":hex(va),"entry_window":window(va,va+0x20)})
                    callback_inventory.append({"vptr":hex(vptr),"slots":slots})
                sync_downstream=[]
                for va in sorted({int(c["target"],16) for c in sync_cfg["calls"] if c["target"]}):
                    if start<=va-BASE<start+len(code):
                        sync_downstream.append({"target":hex(va),"entry_window":window(va,va+0x40)})
                boundary_inventory={"sync_target":hex(tail_sync),"sync_cfg":sync_cfg,
                    "sync_direct_call_inventory":sync_downstream,"callback_candidates":callback_inventory,
                    "actual_member_type_verified":False,"sync_teardown_executed":False,
                    "promotion_authorized":False}
                # Native synchronization-object teardown: prove the actual
                # ownership-state branches, vptr transitions and list unlink.
                sync_import=bl_target(0x038e1aa4)
                assert sync_import==0x040037c0
                sync_vptr_first=materialized(0x038e1a94,0x038e1a98)
                sync_vptr_final=materialized(0x038e1aa8,0x038e1aac)+16
                assert len(sync_cfg["instructions"])==47
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM);rpages=set()
                re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                for ins in sync_cfg["instructions"]:rmap(int(ins["va"],16))
                for va in (sync_import,lock_enter,lock_exit):rmap(va)
                sync_obj=rf+0x9000;sync_owner=rf+0xa000
                sync_trace=[]
                def sync_boundary(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0)
                    if addr==sync_import:
                        assert x0==sync_obj+0x20
                        assert struct.unpack("<Q",bytes(uc.mem_read(sync_obj,8)))[0]==sync_vptr_first
                        sync_trace.append("external_destroy")
                    else:
                        assert x0==sync_owner+0xb0
                        assert struct.unpack("<Q",bytes(uc.mem_read(sync_obj,8)))[0]==sync_vptr_final
                        sync_trace.append("lock" if addr==lock_enter else "unlock")
                    uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                for va in (sync_import,lock_enter,lock_exit):
                    re.hook_add(unicorn.UC_HOOK_CODE,sync_boundary,begin=va,end=va)
                sync_cases=[]
                for state in (0,1,sync_owner):
                    for locking in (0,1):
                        for off in (0x10,0x60):
                            for neighbors in ("both","previous","next","none"):
                                si=bytearray(0x110);oi=bytearray(0x210)
                                si[:8]=si[-8:]=bytes([0xa5])*8;oi[:8]=oi[-8:]=bytes([0xa5])*8
                                struct.pack_into("<QQ",si,8,0x1111222233334444,state)
                                struct.pack_into("<II",oi,8+0x80,3,off)
                                struct.pack_into("<I",oi,8+0xd0,locking)
                                prev=sync_owner+0x100 if neighbors in ("both","previous") else 0
                                nxt=sync_owner+0x120 if neighbors in ("both","next") else 0
                                struct.pack_into("<QQ",si,8+off,prev,nxt)
                                if prev:struct.pack_into("<Q",oi,8+0x108,sync_obj+off)
                                if nxt:struct.pack_into("<Q",oi,8+0x120,sync_obj+off)
                                es=bytearray(si);eo=bytearray(oi)
                                struct.pack_into("<QQ",es,8,sync_vptr_final,1)
                                want=["external_destroy"]
                                if state==sync_owner:
                                    if locking:want.extend(["lock","unlock"])
                                    struct.pack_into("<QQ",es,8+off,0,0)
                                    struct.pack_into("<I",eo,8+0x80,2)
                                    if prev:struct.pack_into("<Q",eo,8+0x108,nxt)
                                    if nxt:struct.pack_into("<Q",eo,8+0x120,prev)
                                re.mem_write(sync_obj-8,bytes(si));re.mem_write(sync_owner-8,bytes(oi))
                                sync_trace.clear()
                                re.reg_write(UC_ARM64_REG_X0,sync_obj);re.reg_write(UC_ARM64_REG_SP,rsp)
                                re.reg_write(UC_ARM64_REG_X30,rstop);re.emu_start(tail_sync,rstop,count=4096)
                                assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                                assert sync_trace==want,(state,locking,off,neighbors,sync_trace,want)
                                assert bytes(re.mem_read(sync_obj-8,len(es)))==bytes(es)
                                assert bytes(re.mem_read(sync_owner-8,len(eo)))==bytes(eo)
                                sync_cases.append({"owner_state":"owned" if state==sync_owner else state,
                                    "locking":bool(locking),"node_offset":off,"neighbors":neighbors,
                                    "native_unlink":state==sync_owner,"trace":list(sync_trace),"memory_verified":True})
                assert len(sync_cases)==48
                # Resolve the tail class callbacks by the real relocated slots.
                tail_callbacks=[BASE+relative(tail_vptr+off) for off in (0x80,0x88)]
                assert tail_callbacks==[0x03868140,0x03868144]
                callback_cases=[]
                for target in tail_callbacks:
                    assert decode_at(target).mnemonic=="ret"
                    rmap(target)
                    for fill in (0,0x5a,0xff):
                        img=bytes([fill])*0x200
                        re.mem_write(sync_obj, img)
                        re.reg_write(UC_ARM64_REG_X0,sync_obj);re.reg_write(UC_ARM64_REG_SP,rsp)
                        re.reg_write(UC_ARM64_REG_X30,rstop);re.emu_start(target,rstop,count=8)
                        assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                        assert re.reg_read(UC_ARM64_REG_X0)==sync_obj
                        assert bytes(re.mem_read(sync_obj,len(img)))==img
                        callback_cases.append({"target":hex(target),"fill":fill,"unchanged":True})
                outer_callback_slots=[]
                for off in (0x190,0x198):
                    value=relative(outer_vptrs[2]+off)
                    if isinstance(value,int):
                        va=BASE+value
                        outer_callback_slots.append({"slot":hex(off),"target":hex(va),
                            "window":window(va,va+0x40) if start<=value<start+len(code) else []})
                sync_dynamic={"cases":sync_cases,"native_sync_teardown_executed":True,
                    "external_destroy_import_fixture":True,"lock_import_fixture":True,
                    "sync_vptr_first":hex(sync_vptr_first),"sync_vptr_final":hex(sync_vptr_final),
                    "tail_callback_cases":callback_cases,"tail_callback_adapter_calls":0,
                    "outer_callback_targets":outer_callback_slots,
                    "actual_member_type_verified":False,"production_ownership_verified":False,
                    "promotion_authorized":False}
                # Verify the actual main-object virtual forwarding thunks
                # and both final RET targets, with the relocated vtable.
                main_vptr=outer_vptrs[2]
                main_callbacks=[BASE+relative(main_vptr+v) for v in (0x80,0x88)]
                main_targets=[BASE+relative(main_vptr+v) for v in (0x190,0x198)]
                assert main_callbacks==[0x02c0c708,0x02c0c714]
                assert main_targets==[0x02bb94f8,0x02bb94fc]
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM);rpages=set()
                re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                for va in (*main_callbacks,*main_targets,main_vptr+0x80,main_vptr+0x190):rmap(va)
                for off,target in zip((0x80,0x88,0x190,0x198),main_callbacks+main_targets):
                    eptr(main_vptr+off,target)
                main_trace=[]
                def main_cb_site(uc,addr,size,user):
                    assert uc.reg_read(UC_ARM64_REG_X0)==sync_obj
                    main_trace.append(addr)
                for va in main_targets:re.hook_add(unicorn.UC_HOOK_CODE,main_cb_site,begin=va,end=va)
                main_callback_cases=[]
                for thunk,target in zip(main_callbacks,main_targets):
                    assert decode_at(target).mnemonic=="ret"
                    for fill in (0,0x5a,0xff):
                        img=struct.pack("<Q",main_vptr)+bytes([fill])*0x1f8
                        re.mem_write(sync_obj,img);main_trace.clear()
                        re.reg_write(UC_ARM64_REG_X0,sync_obj);re.reg_write(UC_ARM64_REG_SP,rsp)
                        re.reg_write(UC_ARM64_REG_X30,rstop);re.emu_start(thunk,rstop,count=32)
                        assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                        assert main_trace==[target]
                        assert bytes(re.mem_read(sync_obj,len(img)))==img
                        main_callback_cases.append({"thunk":hex(thunk),"target":hex(target),"fill":fill,"memory_verified":True})
                assert len(main_callback_cases)==6
                main_callback_proof={"cases":main_callback_cases,"native_forwarding_thunks_executed":True,
                    "callback_adapter_calls":0,"actual_member_type_verified":False,"promotion_authorized":False}
                # Original first internal cleanup: nonnull global, indexed
                # lookup, lifecycle gates, lazy initialization and final call.
                # The imported TLS/guard routines and unresolved virtual
                # callbacks are explicitly modeled, not claimed as recovered.
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM);rpages=set()
                re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                for ins in first_graph["instructions"]:rmap(int(ins["va"],16))
                index_got=got_at(0x03407528,0x0340752c)
                guard_got=got_at(0x034075d8,0x034075e0)
                singleton_got=got_at(0x034075f0,0x034075fc)
                init_vptr_got=got_at(0x03407654,0x0340765c)
                init_vptr=relative(init_vptr_got)
                assert isinstance(init_vptr,int)
                init_vptr=BASE+init_vptr+16
                tls_import=bl_target(0x03407588)
                guard_enter=bl_target(0x03407648);guard_exit=bl_target(0x03407670)
                final_cleanup=bl_target(0x03407628)
                assert (tls_import,guard_enter,guard_exit,final_cleanup)==(0x040033a0,0x040030d0,0x040030e0,0x00901830)
                for va in (first_got,index_got,guard_got,singleton_got,init_vptr_got,tls_got,
                           tls_import,guard_enter,guard_exit,final_cleanup):rmap(va)
                cell=rf+0x100;idcell=rf+0x200;guard=rf+0x300;singleton=rf+0x350;field=rf+0x400
                root=rf+0x1000;table=rf+0x2000;array=rf+0x3000;candidate=rf+0x4000
                tls_root=rf+0x5000;tls_ctx=rf+0x6000;vt=rf+0x7000;cb60=rf+0x7100;cb20=rf+0x7200
                eptr(first_got,cell);eptr(index_got,idcell);eptr(guard_got,guard)
                eptr(singleton_got,singleton);eptr(init_vptr_got,init_vptr-16)
                eptr(tls_got,rf+0x380);eptr(rf+0x380,tls_root)
                eptr(vt+0x60,cb60);eptr(vt+0x20,cb20)
                first_trace=[];first_params=[0,0,0]
                def first_boundary(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1)
                    if addr==tls_import:
                        assert x0==0x1357;first_trace.append("tls")
                        result=tls_ctx
                    elif addr==cb60:
                        assert x0==tls_ctx;first_trace.append("v60");result=first_params[0]
                    elif addr==cb20:
                        assert x0==candidate and x1==singleton
                        first_trace.append("v20");result=first_params[1]
                    elif addr==guard_enter:
                        assert x0==guard;first_trace.append("guard_enter");result=first_params[2]
                    elif addr==guard_exit:
                        assert x0==guard;first_trace.append("guard_exit");result=0
                    else:
                        assert addr==final_cleanup and x0==candidate
                        first_trace.append("final_cleanup");result=0
                    uc.reg_write(UC_ARM64_REG_X0,result)
                    uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                for va in (tls_import,cb60,cb20,guard_enter,guard_exit,final_cleanup):
                    re.hook_add(unicorn.UC_HOOK_CODE,first_boundary,begin=va,end=va)
                first_cases=[]
                index_id=0x200001
                # Cross the selector lookup with all significant global modes.
                for mode in (0,1,2,0xffffffff):
                    for lookup_case in ("zero_index","missing","disabled","id_mismatch","hit"):
                        for category,level,pred,field_match in ((0,16,1,True),(0,17,1,True),
                            (1,17,1,True),(2,17,1,True),(3,17,0,True),
                            (4,17,1,False),(5,17,1,True)):
                            ri=bytearray(0x600);ci=bytearray(0x300)
                            struct.pack_into("<Q",ri,0x1c0,table)
                            struct.pack_into("<I",ri,0x288,mode)
                            struct.pack_into("<I",ri,0x5e8,category)
                            struct.pack_into("<Q",ci,0,vt)
                            struct.pack_into("<I",ci,0x248,2 if lookup_case=="disabled" else 0)
                            struct.pack_into("<I",ci,0x230,index_id+(lookup_case=="id_mismatch"))
                            struct.pack_into("<I",ci,0x274,0x1234)
                            eptr(cell,root);eptr(table+8,array)
                            re.mem_write(array,bytes(0x800))
                            eptr(array+((index_id>>17)&0x7ff8),0 if lookup_case=="missing" else candidate)
                            re.mem_write(idcell,struct.pack("<I",0 if lookup_case=="zero_index" else index_id))
                            re.mem_write(root,bytes(ri));re.mem_write(candidate,bytes(ci))
                            eptr(tls_ctx,vt);re.mem_write(tls_root+0x68,struct.pack("<I",0x1357))
                            eptr(singleton,0x99887766);re.mem_write(guard,b"\x01")
                            input_image=bytes([0xa5])*8+struct.pack("<I",0x1234 if field_match else 0x5678)+bytes([0xa5])*8
                            re.mem_write(field-8,input_image)
                            first_params[:]=[level,pred,0];first_trace.clear()
                            re.reg_write(UC_ARM64_REG_X0,field);re.reg_write(UC_ARM64_REG_SP,rsp)
                            re.reg_write(UC_ARM64_REG_X30,rstop);re.emu_start(0x03407504,rstop,count=8192)
                            assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                            mode_active=mode in (1,0xffffffff)
                            gate=mode_active and (level<17 or (category<=4 and bool((0x1a>>category)&1)))
                            hit=lookup_case=="hit"
                            want=["tls","v60"] if mode_active else []
                            if hit:
                                want.append("v20")
                                if gate and pred and field_match:want.append("final_cleanup")
                            assert first_trace==want,(mode,lookup_case,category,level,pred,field_match,first_trace,want)
                            assert bytes(re.mem_read(field-8,len(input_image)))==input_image[:8]+bytes(4)+input_image[12:]
                            assert bytes(re.mem_read(root,len(ri)))==bytes(ri)
                            assert bytes(re.mem_read(candidate,len(ci)))==bytes(ci)
                            first_cases.append({"mode":mode,"lookup":lookup_case,"category":category,"level":level,
                                "predicate":pred,"field_match":field_match,"final_call":int("final_cleanup" in want),
                                "memory_verified":True})
                assert len(first_cases)==140
                lazy_cases=[]
                # Cold guard path: preserve the real conditional singleton
                # vptr initialization and the paired external guard calls.
                eptr(cell,root);re.mem_write(root+0x288,struct.pack("<I",1))
                re.mem_write(root+0x5e8,struct.pack("<I",1))
                re.mem_write(idcell,struct.pack("<I",index_id))
                eptr(array+((index_id>>17)&0x7ff8),candidate)
                re.mem_write(candidate+0x248,bytes(4))
                re.mem_write(candidate+0x230,struct.pack("<I",index_id))
                for acquire in (0,1):
                    for field_value in (0,0x1234):
                        re.mem_write(guard,b"\x00");eptr(singleton,0x99887766)
                        re.mem_write(field,struct.pack("<I",field_value))
                        first_params[:]=[16,1,acquire];first_trace.clear()
                        re.reg_write(UC_ARM64_REG_X0,field);re.reg_write(UC_ARM64_REG_SP,rsp)
                        re.reg_write(UC_ARM64_REG_X30,rstop);re.emu_start(0x03407504,rstop,count=8192)
                        assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                        want=["tls","v60","guard_enter"]+(["guard_exit"] if acquire else [])+["v20"]
                        if field_value==0x1234:want.append("final_cleanup")
                        assert first_trace==want,(acquire,field_value,first_trace,want)
                        assert struct.unpack("<Q",bytes(re.mem_read(singleton,8)))[0]==(init_vptr if acquire else 0x99887766)
                        assert bytes(re.mem_read(field,4))==bytes(4)
                        lazy_cases.append({"acquire":acquire,"field_value":field_value,"trace":list(first_trace)})
                first_dynamic={"entry":"0x3407504","cases":first_cases,"lazy_cases":lazy_cases,
                    "native_nonnull_global_path_executed":True,"native_index_and_state_gates_executed":True,
                    "native_lazy_singleton_write_verified":True,"virtual_callback_fixture":True,
                    "tls_guard_import_fixture":True,"final_cleanup_fixture":True,
                    "final_cleanup_target":hex(final_cleanup),"final_cleanup_window":window(final_cleanup,final_cleanup+0x100),
                    "production_ownership_verified":False,"promotion_authorized":False}
                # Native second-stage lookup and signed count floor. Join
                # it with the first cleanup, retaining only the external
                # TLS/guard and unresolved virtual predicates as fixtures.
                second_cfg=reachable(final_cleanup,final_cleanup+0xe0)
                second_guard_got=got_at(0x00901880,0x00901888)
                second_singleton_got=got_at(0x00901898,0x009018a4)
                second_vptr_got=got_at(0x009018ec,0x009018f4)
                second_vptr_rel=relative(second_vptr_got)
                assert isinstance(second_vptr_rel,int)
                second_vptr=BASE+second_vptr_rel+16
                assert got_at(0x00901830,0x00901834)==first_got
                assert bl_target(0x009018e0)==guard_enter and bl_target(0x00901908)==guard_exit
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM);rpages=set()
                re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                target_obj=0x7e000000
                re.mem_map(target_obj,0x33000,UC_PROT_READ|UC_PROT_WRITE)
                for graph in (first_graph,second_cfg):
                    for ins in graph["instructions"]:rmap(int(ins["va"],16))
                for va in (first_got,index_got,guard_got,singleton_got,init_vptr_got,tls_got,
                    second_guard_got,second_singleton_got,second_vptr_got,tls_import,guard_enter,guard_exit):
                    rmap(va)
                second_guard=rf+0x450;second_singleton=rf+0x480
                eptr(first_got,cell);eptr(index_got,idcell);eptr(guard_got,guard)
                eptr(singleton_got,singleton);eptr(init_vptr_got,init_vptr-16)
                eptr(tls_got,rf+0x380);eptr(rf+0x380,tls_root)
                eptr(second_guard_got,second_guard);eptr(second_singleton_got,second_singleton)
                eptr(second_vptr_got,second_vptr-16)
                eptr(vt+0x60,cb60);eptr(vt+0x20,cb20);eptr(tls_ctx,vt)
                re.mem_write(tls_root+0x68,struct.pack("<I",0x1357))
                second_trace=[];second_params=[0,0,0]
                def second_boundary(uc,addr,size,user):
                    x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1)
                    if addr==final_cleanup:
                        assert x0==candidate;second_trace.append("native_second");return
                    if addr==tls_import:
                        assert x0==0x1357;second_trace.append("tls");result=tls_ctx
                    elif addr==cb60:
                        assert x0==tls_ctx;second_trace.append("v60");result=16
                    elif addr==cb20:
                        if x0==candidate:
                            assert x1==singleton;second_trace.append("first_predicate");result=second_params[0]
                        else:
                            assert x0==target_obj and x1==second_singleton
                            second_trace.append("second_predicate");result=second_params[1]
                    elif addr==guard_enter:
                        assert x0==second_guard;second_trace.append("guard_enter");result=second_params[2]
                    else:
                        assert addr==guard_exit and x0==second_guard
                        second_trace.append("guard_exit");result=0
                    uc.reg_write(UC_ARM64_REG_X0,result)
                    uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                for va in (final_cleanup,tls_import,cb60,cb20,guard_enter,guard_exit):
                    re.hook_add(unicorn.UC_HOOK_CODE,second_boundary,begin=va,end=va)
                second_id=0x400001;count_off=0x315b8
                def prepare_second(scenario,count,field_match=True,warm=True):
                    ri=bytearray(0x600);ci=bytearray(0x300);ti=bytearray([0x5a])*0x33000
                    struct.pack_into("<Q",ri,0x1c0,table)
                    struct.pack_into("<I",ri,0x288,1)
                    struct.pack_into("<I",ri,0x5e8,1)
                    struct.pack_into("<Q",ci,0,vt)
                    struct.pack_into("<I",ci,0x230,index_id)
                    struct.pack_into("<I",ci,0x274,0 if scenario=="zero_id" else second_id)
                    struct.pack_into("<Q",ti,0,vt)
                    struct.pack_into("<I",ti,0x248,2 if scenario=="disabled" else 0)
                    struct.pack_into("<I",ti,0x230,second_id+(scenario=="mismatch"))
                    struct.pack_into("<I",ti,count_off,count)
                    eptr(cell,0 if scenario=="null_global" else root);eptr(table+8,array)
                    re.mem_write(array,bytes(0x800))
                    eptr(array+((index_id>>17)&0x7ff8),candidate)
                    eptr(array+((second_id>>17)&0x7ff8),0 if scenario=="missing" else target_obj)
                    re.mem_write(idcell,struct.pack("<I",index_id))
                    re.mem_write(root,bytes(ri));re.mem_write(candidate,bytes(ci))
                    re.mem_write(target_obj,bytes(ti))
                    re.mem_write(guard,b"\x01");eptr(singleton,0x99887766)
                    re.mem_write(second_guard,b"\x01" if warm else b"\x00")
                    eptr(second_singleton,0x11223344)
                    re.mem_write(field,struct.pack("<I",second_id if field_match else 0x8765))
                    return ri,ci,ti
                second_cases=[]
                for scenario in ("null_global","zero_id","missing","disabled","mismatch","hit"):
                    for count in (0,1,2,3,0x7fffffff,0x80000000,0xffffffff):
                        for pred in (0,1):
                            ri,ci,ti=prepare_second(scenario,count)
                            second_params[:]=[1,pred,0];second_trace.clear()
                            re.reg_write(UC_ARM64_REG_X0,candidate);re.reg_write(UC_ARM64_REG_SP,rsp)
                            re.reg_write(UC_ARM64_REG_X30,rstop);re.emu_start(final_cleanup,rstop,count=4096)
                            assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                            want=["native_second"]+(["second_predicate"] if scenario=="hit" else [])
                            assert second_trace==want,(scenario,count,pred,second_trace,want)
                            decrement=scenario=="hit" and pred==1 and 2<=count<=0x7fffffff
                            if decrement:struct.pack_into("<I",ti,count_off,count-1)
                            assert bytes(re.mem_read(root,len(ri)))==bytes(ri)
                            assert bytes(re.mem_read(candidate,len(ci)))==bytes(ci)
                            assert bytes(re.mem_read(target_obj,len(ti)))==bytes(ti)
                            second_cases.append({"lookup":scenario,"count":count,"predicate":pred,
                                "decremented":bool(decrement),"memory_verified":True})
                assert len(second_cases)==84
                second_lazy=[]
                for acquire in (0,1):
                    for pred in (0,1):
                        ri,ci,ti=prepare_second("hit",3,warm=False)
                        second_params[:]=[1,pred,acquire];second_trace.clear()
                        re.reg_write(UC_ARM64_REG_X0,candidate);re.reg_write(UC_ARM64_REG_SP,rsp)
                        re.reg_write(UC_ARM64_REG_X30,rstop);re.emu_start(final_cleanup,rstop,count=4096)
                        assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                        assert second_trace==["native_second","guard_enter"]+(["guard_exit"] if acquire else [])+["second_predicate"]
                        assert struct.unpack("<Q",bytes(re.mem_read(second_singleton,8)))[0]==(second_vptr if acquire else 0x11223344)
                        if pred:struct.pack_into("<I",ti,count_off,2)
                        assert bytes(re.mem_read(target_obj,len(ti)))==bytes(ti)
                        second_lazy.append({"acquire":acquire,"predicate":pred,"trace":list(second_trace)})
                second_joined=[]
                for first_pred in (0,1):
                    for second_pred in (0,1):
                        for field_match in (False,True):
                            for count in (1,3):
                                ri,ci,ti=prepare_second("hit",count,field_match=field_match)
                                second_params[:]=[first_pred,second_pred,0];second_trace.clear()
                                re.reg_write(UC_ARM64_REG_X0,field);re.reg_write(UC_ARM64_REG_SP,rsp)
                                re.reg_write(UC_ARM64_REG_X30,rstop);re.emu_start(0x03407504,rstop,count=8192)
                                assert re.reg_read(UC_ARM64_REG_PC)==rstop and re.reg_read(UC_ARM64_REG_SP)==rsp
                                entered=bool(first_pred and field_match)
                                want=["tls","v60","first_predicate"]+(["native_second","second_predicate"] if entered else [])
                                assert second_trace==want,(first_pred,second_pred,field_match,count,second_trace,want)
                                decrement=entered and second_pred and count>=2
                                if decrement:struct.pack_into("<I",ti,count_off,count-1)
                                assert bytes(re.mem_read(field,4))==bytes(4)
                                assert bytes(re.mem_read(root,len(ri)))==bytes(ri)
                                assert bytes(re.mem_read(candidate,len(ci)))==bytes(ci)
                                assert bytes(re.mem_read(target_obj,len(ti)))==bytes(ti)
                                second_joined.append({"first_predicate":first_pred,"second_predicate":second_pred,
                                    "field_match":field_match,"initial_count":count,"native_second_entered":entered,
                                    "decremented":bool(decrement),"trace":list(second_trace)})
                assert len(second_joined)==16
                second_proof={"entry":hex(final_cleanup),"cfg":second_cfg,"cases":second_cases,
                    "lazy_cases":second_lazy,"joined_cases":second_joined,"count_offset":hex(count_off),
                    "signed_count_floor":2,"native_first_second_same_execution":True,
                    "second_cleanup_adapter_calls":0,"virtual_predicates_fixture":True,
                    "tls_guard_import_fixture":True,"production_ownership_verified":False,
                    "promotion_authorized":False}
                # Bounded executable-wide scan for materializations of the
                # recovered large field offset. Track ADD/SUB immediates and
                # register copies along straight-line fallthrough only;
                # report candidate receiver identities separately.
                counter_refs=[];counter_seen=set();counter_seeds=0
                for j,(word,) in enumerate(struct.iter_unpack("<I",code)):
                    if word&0xff000000!=0x91000000:continue
                    if not word&(1<<22) or ((word>>10)&0xfff) not in (0x30,0x31,0x32):continue
                    seed=add_imm(word)
                    if not seed or seed["rd"]==31:continue
                    counter_seeds+=1
                    seed_va=BASE+start+j*4
                    tracked={"x"+str(seed["rd"]):seed["imm"]}
                    for step in range(1,25):
                        va=seed_va+step*4
                        if va-BASE>=start+len(code) or not tracked:break
                        ins=decode_at(va);m=ins.mnemonic;ops=ins.operands
                        if m in ("b","bl","blr","br","ret","eret","brk","udf"):break
                        for op in ops:
                            if op.type!=ARM64_OP_MEM or op.mem.index or ins.writeback:continue
                            reg=ins.reg_name(op.mem.base)
                            if reg not in tracked or tracked[reg]+op.mem.disp!=count_off:continue
                            key=(seed_va,va)
                            if key in counter_seen:continue
                            counter_seen.add(key)
                            role="read" if m.startswith("ld") else "write" if m.startswith("st") else "other"
                            counter_refs.append({"seed":hex(seed_va),"site":hex(va),"role":role,
                                "instruction":m+" "+ins.op_str,
                                "base_register":reg,"effective_offset":hex(count_off),
                                "window":window(max(BASE+start,seed_va-12),min(BASE+start+len(code),va+36))})
                        before=dict(tracked)
                        for reg in ins.regs_access()[1]:
                            tracked.pop(canonical(ins.reg_name(reg)),None)
                        if len(ops)==3 and m in ("add","sub") and ops[0].type==ARM64_OP_REG and ops[1].type==ARM64_OP_REG and ops[2].type==ARM64_OP_IMM:
                            dst=ins.reg_name(ops[0].reg);src=ins.reg_name(ops[1].reg)
                            ai=add_imm(int.from_bytes(ins.bytes,"little")^(0x40000000 if m=="sub" else 0))
                            if ai and dst.startswith("x") and src in before:
                                tracked[dst]=before[src]+(ai["imm"] if m=="add" else -ai["imm"])
                        elif m=="mov" and len(ops)==2 and all(o.type==ARM64_OP_REG for o in ops):
                            dst=ins.reg_name(ops[0].reg);src=ins.reg_name(ops[1].reg)
                            if dst.startswith("x") and src in before:tracked[dst]=before[src]
                counter_sites={int(row["site"],16) for row in counter_refs}
                assert {0x009018b8,0x009018c8}<=counter_sites
                # Preserve neighboring original entry evidence separately:
                # adjacency alone is not proof of a complementary operation.
                adjacent_counter_cfg=reachable(0x00901910,0x00901b10)
                counter_inventory={"offset":hex(count_off),"seed_count":counter_seeds,
                    "candidate_reference_count":len(counter_refs),"unique_sites":len(counter_sites),
                    "read_sites":sorted({r["site"] for r in counter_refs if r["role"]=="read"}),
                    "write_sites":sorted({r["site"] for r in counter_refs if r["role"]=="write"}),
                    "references":counter_refs,"adjacent_entry_cfg":adjacent_counter_cfg,
                    "known_decrement_sites_verified":True,
                    "scope":"ADD shifted immediate seeds 0x30000/0x31000/0x32000; 24-instruction fallthrough, no indexed addressing or interprocedural tracking",
                    "receiver_identity_verified":False,"increment_verified":False,
                    "initialization_verified":False,"promotion_authorized":False}
                # Execute the actual bounded append suffix, including the
                # original indexed store. Do not assume that the enclosing
                # function or constructor has already been identified.
                increment_entry=0x009017ac;increment_stop=0x009017ec
                increment_cfg=reachable(increment_entry,increment_stop)
                assert len(increment_cfg["instructions"])==16
                assert all(e.get("target")==hex(increment_stop) for e in increment_cfg["exits"])
                re=Uc(UC_ARCH_ARM64,UC_MODE_ARM);rpages=set()
                re.mem_map(rf,0x10000,UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC)
                re.mem_map(target_obj,0x33000,UC_PROT_READ|UC_PROT_WRITE)
                for graph in (increment_cfg,second_cfg):
                    for ins in graph["instructions"]:rmap(int(ins["va"],16))
                ring=rf+0xb000
                ring_base=0x315a8
                increment_cases=[]
                for capacity in (1,2,3,4,8):
                    for head in range(capacity):
                        for count in range(capacity+1):
                            ti=bytearray([0x5a])*0x33000
                            struct.pack_into("<Qiii",ti,ring_base,ring,capacity,head,count)
                            records=bytearray(struct.pack("<I",0xa5a5a5a5)*(capacity+4))
                            # Two guard words at each end; actual array starts
                            # at ring, with no valid index outside capacity.
                            re.mem_write(ring-8,bytes(records));re.mem_write(target_obj,bytes(ti))
                            re.reg_write(UC_ARM64_REG_X19,target_obj)
                            re.reg_write(UC_ARM64_REG_SP,rsp)
                            re.emu_start(increment_entry,increment_stop,count=128)
                            assert re.reg_read(UC_ARM64_REG_PC)==increment_stop
                            assert re.reg_read(UC_ARM64_REG_SP)==rsp
                            assert re.reg_read(UC_ARM64_REG_X19)==target_obj
                            index=None
                            if count<capacity:
                                index=(head+count)%capacity
                                struct.pack_into("<i",ti,count_off,count+1)
                                struct.pack_into("<I",records,8+4*index,1)
                            assert bytes(re.mem_read(target_obj,len(ti)))==bytes(ti)
                            assert bytes(re.mem_read(ring-8,len(records)))==bytes(records)
                            increment_cases.append({"capacity":capacity,"head":head,"initial_count":count,
                                "final_count":count+int(count<capacity),"index":index,
                                "wrapped":index is not None and head+count>=capacity,
                                "complete_memory_verified":True})
                assert len(increment_cases)==112
                # Preserve original producer context for identifying the entry
                # and the constructor's record array assignment next.
                producer_window=window(0x00901630,0x00901830)
                assert any(int(row["va"],16)==increment_entry for row in producer_window)
                increment_proof={"entry":hex(increment_entry),"stop":hex(increment_stop),
                    "cfg":increment_cfg,"cases":increment_cases,"native_increment_executed":True,
                    "native_indexed_store_executed":True,"ring_base":hex(ring_base),
                    "array_pointer_offset":"0x315a8","capacity_offset":"0x315b0",
                    "head_offset":"0x315b4","count_offset":hex(count_off),
                    "producer_window":producer_window,"full_producer_entry_verified":False,
                    "initialization_verified":False,"production_ownership_verified":False,
                    "promotion_authorized":False}
                selection_proof["native_internal_counter_increment_proof"]=increment_proof
                print("REMAKE_INTERNAL_COUNTER_INCREMENT_PROOF",json.dumps(increment_proof),flush=True)
                selection_proof["native_internal_counter_inventory"]=counter_inventory
                print("REMAKE_INTERNAL_COUNTER_INVENTORY",json.dumps(counter_inventory),flush=True)
                selection_proof["native_second_internal_cleanup_proof"]=second_proof
                print("REMAKE_SECOND_INTERNAL_CLEANUP_PROOF",json.dumps(second_proof),flush=True)
                selection_proof["native_first_internal_cleanup_proof"]=first_dynamic
                print("REMAKE_FIRST_INTERNAL_CLEANUP_PROOF",json.dumps(first_dynamic),flush=True)
                selection_proof["native_main_callback_proof"]=main_callback_proof
                print("REMAKE_MAIN_CALLBACK_PROOF",json.dumps(main_callback_proof),flush=True)
                selection_proof["native_sync_teardown_proof"]=sync_dynamic
                print("REMAKE_SYNC_TEARDOWN_PROOF",json.dumps(sync_dynamic),flush=True)
                selection_proof["native_destructor_boundary_inventory"]=boundary_inventory
                print("REMAKE_DESTRUCTOR_BOUNDARY_INVENTORY",json.dumps(boundary_inventory),flush=True)
                selection_proof["native_complete_destructor_proof"]=complete_proof
                print("REMAKE_COMPLETE_DESTRUCTOR_PROOF",json.dumps(complete_proof),flush=True)
                selection_proof["native_state_notification_joined_proof"]=joined_state_proof
                print("REMAKE_STATE_NOTIFICATION_JOINED_PROOF",json.dumps(joined_state_proof),flush=True)
                selection_proof["native_owner_predicate_proof"]=pred_proof
                print("REMAKE_OWNER_PREDICATE_PROOF",json.dumps(pred_proof),flush=True)
                selection_proof["native_owner_notification_proof"]=notify_proof
                print("REMAKE_OWNER_NOTIFICATION_PROOF",json.dumps(notify_proof),flush=True)
                selection_proof["native_active_state_transition_proof"]=state_proof
                print("REMAKE_ACTIVE_STATE_TRANSITION_PROOF",json.dumps(state_proof),flush=True)
                selection_proof["native_tail_nonempty_list_proof"]=list_proof
                print("REMAKE_TAIL_NONEMPTY_LIST_PROOF",json.dumps(list_proof),flush=True)
                selection_proof["native_tail_destructor_dynamic_proof"]=tail_dynamic
                print("REMAKE_TAIL_DESTRUCTOR_DYNAMIC_PROOF",json.dumps(tail_dynamic),flush=True)
                selection_proof["native_outer_cleanup_entry_proof"]=entry_proof
                print("REMAKE_OUTER_CLEANUP_ENTRY_PROOF",json.dumps(entry_proof),flush=True)
                selection_proof["native_cleanup_full_chain_proof"]=full_proof
                print("REMAKE_CLEANUP_FULL_CHAIN_PROOF",json.dumps(full_proof),flush=True)
                selection_proof["native_release_recycle_joined_proof"]=release_join_proof
                print("REMAKE_RELEASE_RECYCLE_JOINED_PROOF",json.dumps(release_join_proof),flush=True)
                selection_proof["native_resource_recycler_proof"]=recycler_proof
                print("REMAKE_RESOURCE_RECYCLER_PROOF",json.dumps(recycler_proof),flush=True)
                selection_proof["native_resource_release_proof"]=release_proof
                print("REMAKE_RESOURCE_RELEASE_PROOF",json.dumps(release_proof),flush=True)
                selection_proof["native_resource_match_proof"]=native_match_proof
                print("REMAKE_RESOURCE_MATCH_PROOF",json.dumps(native_match_proof),flush=True)
                selection_proof["native_resource_derived_constructor_proof"]=derived_proof
                print("REMAKE_RESOURCE_DERIVED_CONSTRUCTOR_PROOF",json.dumps(derived_proof),flush=True)
                selection_proof["native_resource_registration_proof"]=registration_proof
                print("REMAKE_RESOURCE_REGISTRATION_PROOF",json.dumps(registration_proof),flush=True)
                selection_proof["native_resource_type_refinement"]=resource_type_proof
                print("REMAKE_RESOURCE_TYPE_REFINEMENT",json.dumps({k:v for k,v in resource_type_proof.items()
                    if k not in ("global_references","refined_candidates")}),flush=True)
                print("REMAKE_RESOURCE_GLOBAL_REFS",json.dumps(global_refs[:80]),flush=True)
                print("REMAKE_RESOURCE_REFINED_PAIR_SAMPLE",json.dumps([
                    {"release_target":k[0],"match_target":k[1],"address_points":v[:8],"count":len(v)}
                    for k,v in sorted(refined_groups.items(),key=lambda p:(-len(p[1]),p[0]))[:24]]),flush=True)
                selection_proof["native_resource_vtable_candidate_inventory"]=pair_inventory
                print("REMAKE_RESOURCE_VTABLE_CANDIDATES",json.dumps({k:v for k,v in pair_inventory.items() if k!="candidates"}),flush=True)
                print("REMAKE_RESOURCE_VTABLE_PAIR_SAMPLE",json.dumps([
                    {"release_target":k[0],"match_target":k[1],"address_points":v[:8],"count":len(v)}
                    for k,v in sorted(pair_groups.items(),key=lambda p:(-len(p[1]),p[0]))[:24]]),flush=True)
                selection_proof["native_cleanup_manager_joined_proof"]=joined_dynamic
                print("REMAKE_CLEANUP_MANAGER_JOINED_PROOF",json.dumps(joined_dynamic),flush=True)
                selection_proof["native_manager_child_dynamic_proof"]=child_dynamic
                print("REMAKE_MANAGER_CHILD_DYNAMIC_PROOF",json.dumps(child_dynamic),flush=True)
                selection_proof["native_manager_lookup_dynamic_proof"]=manager_dynamic
                print("REMAKE_MANAGER_LOOKUP_DYNAMIC_PROOF",json.dumps(manager_dynamic),flush=True)
                selection_proof["native_cleanup_helper_dynamic_proof"]=helper_dynamic
                print("REMAKE_CLEANUP_HELPER_DYNAMIC_PROOF",json.dumps(helper_dynamic),flush=True)
                selection_proof["native_cleanup_deep_proof"]=cleanup_deep
                print("REMAKE_CLEANUP_DEEP_PROOF",json.dumps(cleanup_deep),flush=True)
                selection_proof["native_cleanup_suffix_proof"]=cleanup_proof
                print("REMAKE_CLEANUP_SUFFIX_PROOF",json.dumps(cleanup_proof),flush=True)
                selection_proof["nested_message_lifecycle"]=lifecycle
                print("REMAKE_NESTED_LIFECYCLE",json.dumps(lifecycle),flush=True)
                selection_proof["nested_message_receiver_construction"]=nested_construction
                print("REMAKE_NESTED_MESSAGE_RECEIVER_CONSTRUCTION",json.dumps(nested_construction),flush=True)
                if a.message_dispatch:
                    # Join the proven native Item caller with the proven
                    # message core in the same invocation. An explicit
                    # outer-lookup adapter bypasses ONLY the unresolved
                    # 0x006F50A0 receiver wrapper (not resource/label lookup).
                    import zlib
                    from audit_item_remake_names import get,parse_sarc,parse_msbt,decompress,visible_msbt,LOCALES
                    pinned_dispatch=json.loads((a.message_dispatch/"message-dispatch.json").read_text())
                    assert pinned_dispatch["elf_sha256"]==sha(elf) and pinned_dispatch["nso_sha256"]==sha(nso)
                    assert sha((a.message_dispatch/"message-dispatch.json").read_bytes())=="8d9b9a52be6a66f8c55f426c8a32188535c453ea50bcaf0b27931da39dfd0781"
                    pinned={(r["locale"],r["member"],r["label"]):r for r in pinned_dispatch["photo_representative"]["exact_original_key_records"]}
                    assert len(pinned)==112
                    assert template=="%s.msbt"
                    map_original(0x01c13270,0x01c13540-0x01c13270)
                    map_original(lookup,4)
                    for cfg2 in [core_cfg,*downstream_cfg.values()]:
                        for r in cfg2["instructions"]:map_original(int(r["va"],16),4)
                    map_original(0x041e0148,12)
                    assert struct.unpack("<iii",raw(0x041e0148-BASE,12))==(-1,-2,-4)
                    def relocate_slot(addr):
                        target=relative(addr);assert isinstance(target,int),hex(addr)
                        map_original(addr,8);pointer(addr,BASE+target)
                        return BASE+target
                    for vptr2 in (resource_vptr,buffer_vptr,BASE+core_buffer_target+16):
                        t=relocate_slot(vptr2+0x18);map_original(t,0x14)
                    relocate_slot(0x04bb2d88)
                    output_vptr=relocate_slot(0x04bb4ca0)+16
                    terminator=relocate_slot(output_vptr+0x18)
                    assert terminator==0x038d125c
                    map_original(terminator,0x14)
                    memcpy_plt=0x04004470;map_original(memcpy_plt,16)
                    msgmem=0x79000000;msgsize=0x2000000
                    assert all(msgmem+msgsize<=lo_addr or msgmem>hi_addr for lo_addr,hi_addr,_ in emu.mem_regions())
                    emu.mem_map(msgmem,msgsize,UC_PROT_READ|UC_PROT_WRITE)
                    msg_array=msgmem+0x1000;msg_records=msgmem+0x2000;msg_ptrs=msgmem+0x3000
                    msg_out=msgmem+0x4008;capacity=1024
                    # Execute the recovered reset virtual function by
                    # itself before testing the full outer wrapper. Only
                    # use a host adapter for the verified memset import.
                    reset_closed=all(e["reason"]=="ret" for e in reset_cfg["exits"]) and all(c["target"]=="0x4004450" for c in reset_cfg["calls"])
                    reset_proof={"cases":0,"closed_cfg":reset_closed,"external_memset_compatibility":True,
                        "constructor_object_fixture":True,"production_object_lifetime_verified":False}
                    rewrite_closed=bool(rewrite_cfg["exits"]) and all(e["reason"]=="ret" for e in rewrite_cfg["exits"]) and all(c["target"]=="0x4004450" for c in rewrite_cfg["calls"])
                    assert reset_closed and rewrite_closed
                    assert len(reset_cfg["instructions"])==len(rewrite_cfg["instructions"])==30
                    differences=[(x,y) for x,y in zip(reset_cfg["instructions"],rewrite_cfg["instructions"]) if x["raw"]!=y["raw"]]
                    assert len(differences)==1 and differences[0][0]["va"]=="0x00B442A8" and differences[0][1]["va"]=="0x006F5E7C"
                    if reset_closed:
                        for cfg3 in (reset_cfg,rewrite_cfg):
                            for r in cfg3["instructions"]:map_original(int(r["va"],16),4)
                        memset_plt=0x04004450;map_original(memset_plt,16)
                        reset_obj=msgmem+0x6000
                        reset_text=msgmem+0x7008
                        reset_name=msgmem+0x8008
                        reset_key=msgmem+0x9008
                        memset_calls=[]
                        def host_reset_memset(uc,addr,size,user):
                            dst,value,n=[uc.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2)]
                            assert dst in (reset_text,reset_name,reset_key) and value==0 and 0<n<=2048,(hex(dst),value,n)
                            uc.mem_write(dst,bytes(n))
                            uc.reg_write(UC_ARM64_REG_X0,dst)
                            uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                            memset_calls.append((dst,n))
                        reset_h=emu.hook_add(UC_HOOK_CODE,host_reset_memset,begin=memset_plt,end=memset_plt)
                        reset_cases=[]
                        dual_reset_cases=[]
                        boundary_reset_cases=[]
                        def reset_snapshot(target,vptr,cap,name_cap,key_cap,has_text=True):
                            emu.mem_write(reset_obj,bytes([165])*0x100)
                            pointer(reset_obj,vptr)
                            pointer(reset_obj+8,reset_text if has_text else 0);u32(reset_obj+0x10,cap)
                            pointer(reset_obj+0x38,reset_name);u32(reset_obj+0x40,name_cap)
                            pointer(reset_obj+0x90,reset_key);u32(reset_obj+0x98,key_cap)
                            text_bytes=max(cap*2,2)
                            regions=((reset_text,text_bytes),(reset_name,name_cap),(reset_key,key_cap))
                            for dst,n in regions:
                                emu.mem_write(dst-8,bytes([165])*8+bytes([90])*n+bytes([165])*8)
                            before=len(memset_calls)
                            execute(target,reset_obj,budget=2048)
                            obj=bytes(emu.mem_read(reset_obj,0x100))
                            assert struct.unpack_from("<Q",obj)[0]==vptr
                            active=has_text and cap>0
                            expected_text=bytes(text_bytes) if active else bytes([90])*text_bytes
                            assert bytes(emu.mem_read(reset_text,text_bytes))==expected_text
                            for dst,n in regions:
                                assert bytes(emu.mem_read(dst-8,8))==bytes([165])*8
                                assert bytes(emu.mem_read(dst+n,8))==bytes([165])*8
                            assert bytes(emu.mem_read(reset_name,1))==bytes(1)
                            assert bytes(emu.mem_read(reset_key,1))==bytes(1)
                            assert obj[0x14]==0
                            calls=memset_calls[before:]
                            assert calls==([(reset_text,cap*2)] if active else [])
                            assert struct.unpack_from('<Q',obj,8)[0]==(reset_text if has_text else 0)
                            assert struct.unpack_from('<I',obj,0x10)[0]==cap
                            buffers=tuple(bytes(emu.mem_read(dst-8,n+16)) for dst,n in regions)
                            return obj[8:],buffers,calls
                        try:
                            for cap in (1,8,64,128):
                                for name_cap in (1,16,64):
                                    for key_cap in (1,16,64):
                                        first=reset_snapshot(reset_va,0x04937f50,cap,name_cap,key_cap)
                                        second=reset_snapshot(rewrite_va,0x048fc7e8,cap,name_cap,key_cap)
                                        assert first==second,(cap,name_cap,key_cap)
                                        reset_cases.append({"utf16_capacity":cap,"name_capacity":name_cap,"key_capacity":key_cap,
                                            "memset_calls":[{"buffer":hex(d),"bytes":n} for d,n in first[2]],
                                            "state_14_30":first[0][0x14-8:0x30-8].hex()})
                                        dual_reset_cases.append({"utf16_capacity":cap,"name_capacity":name_cap,"key_capacity":key_cap,
                                            "object_except_vptr_equal":True,"guarded_buffers_equal":True,"memset_trace_equal":True,
                                            "both_vptrs_preserved":True})
                            # Only the UTF-16 pointer is nullable here. The original
                            # routine dereferences the name/key pointers unconditionally.
                            for has_text,cap in ((True,0),(False,0),(False,8)):
                                for name_cap in (1,16,64):
                                    for key_cap in (1,16,64):
                                        first=reset_snapshot(reset_va,0x04937f50,cap,name_cap,key_cap,has_text)
                                        second=reset_snapshot(rewrite_va,0x048fc7e8,cap,name_cap,key_cap,has_text)
                                        assert first==second and first[2]==[]
                                        boundary_reset_cases.append({"text_pointer_present":has_text,"utf16_capacity":cap,
                                            "name_capacity":name_cap,"key_capacity":key_cap,"memset_calls":0,
                                            "text_buffer_untouched":True,"guarded_buffers_equal":True,"both_vptrs_preserved":True})
                        finally:
                            emu.hook_del(reset_h);emu.ctl_flush_tb()
                        reset_proof.update({"cases":len(reset_cases),"records":reset_cases,
                            "native_reset_executed":True,"guard_bytes_verified":True})
                    assert len(dual_reset_cases)==36
                    dual_reset_proof={"cases":len(dual_reset_cases),"native_invocations":2*len(dual_reset_cases),
                        "constructor_target":hex(reset_va),"rewrite_target":hex(rewrite_va),
                        "full_object_except_vptr_equal":True,"guarded_buffers_equal":True,
                        "memset_trace_equal":True,"both_vptrs_preserved":True,"records":dual_reset_cases,
                        "fixture_only":True,"production_object_lifetime_verified":False,"promotion_authorized":False}
                    assert len(boundary_reset_cases)==27
                    boundary_reset_proof={"cases":len(boundary_reset_cases),"native_invocations":2*len(boundary_reset_cases),
                        "no_memset_on_null_or_zero_utf16":True,"name_key_nonnull_required_by_fixture":True,
                        "records":boundary_reset_cases,"fixture_only":True,"production_object_lifetime_verified":False,
                        "promotion_authorized":False}
                    selection_proof["native_boundary_reset_proof"]=boundary_reset_proof
                    print("REMAKE_BOUNDARY_RESET_PROOF",json.dumps(boundary_reset_proof),flush=True)
                    selection_proof["native_dual_reset_proof"]=dual_reset_proof
                    print("REMAKE_DUAL_RESET_PROOF",json.dumps(dual_reset_proof),flush=True)
                    selection_proof["native_nested_reset_proof"]=reset_proof
                    print("REMAKE_NESTED_RESET_PROOF",json.dumps(reset_proof),flush=True)
                    # Execute the real outer message receiver instead of
                    # redirecting its PC. The receiver uses a fixture with
                    # the proven constructor vptr and independent buffers.
                    assert reset_proof["cases"]==36
                    nested_vptr=0x04937f50
                    assert relocate_slot(nested_vptr+0x38)==reset_va
                    for r in lookup_cfg["instructions"]:map_original(int(r["va"],16),4)
                    actual_output_got=got_at(0x006f50dc,0x006f50e8)
                    assert actual_output_got==0x04bb4ca0
                    assert relocate_slot(actual_output_got)+16==output_vptr
                    nested_obj=receiver+8
                    name_out=msgmem+0xa008;key_out=msgmem+0xb008
                    name_capacity=128;key_capacity=128
                    copies=[0];resets=[0];trace_counts={k:0 for k in ("item","outer_lookup","reset","core","resource","label","output")}
                    def host_copy(uc,addr,size,user):
                        dst,src,n=[uc.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2)]
                        assert 0<=n<=0x10000
                        uc.mem_write(dst,bytes(uc.mem_read(src,n)))
                        uc.reg_write(UC_ARM64_REG_X0,dst)
                        uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                        copies[0]+=1
                    def host_outer_memset(uc,addr,size,user):
                        dst,value,n=[uc.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2)]
                        assert dst==msg_out and value==0 and n==capacity*2,(hex(dst),value,n)
                        uc.mem_write(dst,bytes(n))
                        uc.reg_write(UC_ARM64_REG_X0,dst)
                        uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
                        resets[0]+=1
                    trace_sites={0x01c13270:"item",lookup:"outer_lookup",reset_va:"reset",core_target:"core",
                        resource_find:"resource",label_find:"label",output_copy:"output"}
                    def count_linked(uc,addr,size,user):trace_counts[trace_sites[addr]]+=1
                    emu.ctl_flush_tb()
                    link_hooks=[emu.hook_add(UC_HOOK_CODE,count_linked,begin=addr,end=addr) for addr in trace_sites]
                    link_hooks.extend([emu.hook_add(UC_HOOK_CODE,host_outer_memset,begin=memset_plt,end=memset_plt),
                        emu.hook_add(UC_HOOK_CODE,host_copy,begin=memcpy_plt,end=memcpy_plt),
                        emu.hook_add(UC_HOOK_CODE,host_two_formats,begin=plt_va,end=plt_va)])
                    # Keep the original MSBT section bytes unchanged. Use
                    # fixture descriptors and a CRC-sorted resource registry
                    # identical to the accepted V3 message-core test.
                    text_cases=[]
                    try:
                        for loc in LOCALES:
                            archive_path=f"Message/String_{loc}.sarc.zs";blob=get(archive_path)
                            assert sha(blob)==pinned_dispatch["message_archives"][archive_path]
                            plain,_=decompress(blob,limit=64*1024*1024);_,entries=parse_sarc(plain)
                            wanted={f"Remake/STR_Remake_{d}.msbt" for d in domains}
                            files={name:blob for name,blob in entries if name in wanted}
                            assert set(files)==wanted
                            cursor=msgmem+0x10000;records2=[];original_sections=[]
                            for i,(member,blob) in enumerate(sorted(files.items())):
                                assert blob[:8]==b"MsgStdBn" and blob[8:10]==bytes.fromhex("fffe") and blob[12]==1
                                header=cursor;desc=cursor+0x100;cursor+=0x1000
                                n=struct.unpack_from("<H",blob,14)[0];at=32;section_tags=[]
                                for j in range(n):
                                    tag=blob[at:at+4].decode("ascii");length=struct.unpack_from("<I",blob,at+4)[0]
                                    body=blob[at+16:at+16+length];assert len(body)==length
                                    data=cursor;cursor=(cursor+len(body)+15)&~15
                                    assert cursor<msgmem+msgsize
                                    emu.mem_write(data,body);original_sections.append((data,body))
                                    pointer(desc+j*24,data);u32(desc+j*24+12,len(body));section_tags.append(tag)
                                    if tag=="TXT2":count=struct.unpack_from("<I",body)[0]
                                    at=(at+16+length+15)&~15
                                assert section_tags.count("LBL1")==section_tags.count("TXT2")==1
                                u32(header+0x20,section_tags.index("LBL1"));u32(header+0x24,section_tags.index("TXT2"))
                                pointer(header+0x18,desc);emu.mem_write(header+0x10,bytes([1]))
                                handle=msg_array+i*16;pointer(handle,header);u32(handle+8,count)
                                rec=msg_records+i*0x100;name=member.split("/")[-1].encode("ascii")
                                emu.mem_write(rec+0x10,name+bytes(1));pointer(rec,resource_vptr);pointer(rec+8,rec+0x10)
                                crc=zlib.crc32(name);u32(rec+0x98,crc);u32(rec+0x9c,i);records2.append((crc,rec))
                            u32(list_object+0x38,len(records2));pointer(list_object+0x40,msg_array)
                            u32(list_object+0xf0,len(records2));pointer(list_object+0xf8,msg_ptrs)
                            for j,(_,rec) in enumerate(sorted(records2)):pointer(msg_ptrs+j*8,rec)
                            for name,(table_va,getter,literal) in domains.items():
                                pointer(receiver,table_va)
                                # Exercise every photo for BodyColor; sample
                                # representative and boundary IDs in other
                                # domains to verify explicit negative cases.
                                selected=photo_ids if name=="BodyColor" else sorted({min(photo_ids),6426,max(photo_ids)})
                                for ident in selected:
                                    for slot in range(8):
                                        emu.mem_write(item,struct.pack("<Q",ident))
                                        emu.mem_write(nested_obj,bytes(0x100))
                                        pointer(nested_obj,nested_vptr)
                                        pointer(nested_obj+8,msg_out);u32(nested_obj+0x10,capacity)
                                        pointer(nested_obj+0x38,name_out);u32(nested_obj+0x40,name_capacity)
                                        pointer(nested_obj+0x90,key_out);u32(nested_obj+0x98,key_capacity)
                                        for dst,nbytes in ((msg_out,capacity*2),(name_out,name_capacity),(key_out,key_capacity)):
                                            emu.mem_write(dst-8,bytes([165])*8+bytes([90])*nbytes+bytes([165])*8)
                                        emu.reg_write(UC_ARM64_REG_X1,item);emu.reg_write(UC_ARM64_REG_X2,slot)
                                        ret=execute(0x01c13270,receiver,budget=20000)
                                        key=f"Bromide_06426_{slot}";member=f"Remake/STR_Remake_{name}.msbt"
                                        proof=pinned.get((loc,member,key))
                                        assert ret==int(proof is not None),(loc,name,ident,slot,ret)
                                        units=struct.unpack("<"+"H"*capacity,bytes(emu.mem_read(msg_out,capacity*2)))
                                        n=units.index(0)
                                        data=bytes(emu.mem_read(msg_out,n*2))
                                        # The outer wrapper copies the resource
                                        # name and key to its own buffers even
                                        # when the lookup returns no text.
                                        for dst,cap,expected in ((name_out,name_capacity,f"STR_Remake_{name}"),(key_out,key_capacity,key)):
                                            assert bytes(emu.mem_read(dst,len(expected)+1))==expected.encode("ascii")+bytes(1)
                                            assert bytes(emu.mem_read(dst-8,8))==bytes([165])*8
                                            assert bytes(emu.mem_read(dst+cap,8))==bytes([165])*8
                                        assert bytes(emu.mem_read(msg_out+n*2,2))==bytes(2)
                                        assert bytes(emu.mem_read(msg_out-8,8))==bytes([165])*8
                                        assert bytes(emu.mem_read(msg_out+capacity*2,8))==bytes([165])*8
                                        if proof:
                                            visible,_,err=visible_msbt(data.decode("utf-16-le"))
                                            assert not err and visible==proof["text"],(loc,name,ident,slot,visible)
                                        else:assert n==0
                                        text_cases.append({"id":ident,"domain":name,"slot":slot,"locale":loc,
                                            "key":key,"found":bool(ret),"output_sha256":sha(data)})
                            for addr,body in original_sections:assert bytes(emu.mem_read(addr,len(body)))==body
                    finally:
                        for hook in link_hooks:emu.hook_del(hook)
                        emu.ctl_flush_tb()
                    assert len(text_cases)==14*(479+4*3)*8
                    assert sum(r["found"] for r in text_cases)==479*8*14
                    assert resets[0]==len(text_cases) and all(n==len(text_cases) for n in trace_counts.values())
                    linked_text={"cases":text_cases,"case_count":len(text_cases),
                        "hits":sum(r["found"] for r in text_cases),"misses":sum(not r["found"] for r in text_cases),
                        "trace_counts":trace_counts,"outer_lookup_adapter_calls":0,"native_reset_calls":resets[0],"native_resource_and_key_cache_verified":True,
                        "native_outer_lookup_wrapper_executed":True,"native_item_and_message_core_same_execution":True,
                        "host_memcpy_calls":copies[0],"host_formatter_compatibility":True,
                        "production_loader_verified":False,"promotion_authorized":False}
                    selection_proof["linked_item_text_proof"]=linked_text
                    print("REMAKE_LINKED_ITEM_TEXT",json.dumps({k:v for k,v in linked_text.items() if k!="cases"}),flush=True)

            else:
                print("REMAKE_MESSAGE_RESOLVER_PREFIX",json.dumps({"case_count":0,
                    "reason":"member formatter template requires separate ABI implementation","template":template}),flush=True)


        else:
            print("REMAKE_LINKED_MESSAGE_ARGUMENTS",json.dumps({"cases":0,"reason":"destructor closure not established",
                "promotion_authorized":False}),flush=True)



    # Print concise native evidence to CI log for subsequent independent review.
    print("REMAKE_GETTERS",json.dumps({hex(x):window(x-8,x+24) for x in getter_addresses}))
    print("REMAKE_VTABLES",json.dumps(tables))
    print("REMAKE_CALLER_A",json.dumps(windows["caller_a"][:48]))
    print("REMAKE_CALLER_B",json.dumps(windows["caller_b"][:48]))
    a.out.mkdir(parents=True,exist_ok=False)
    report={"schema":"acnh-remake-getter-proof-candidates-v37","elf_sha256":sha(elf),"nso_sha256":sha(nso),"windows":windows,"vtable_slots":tables,"direct_calls":calls,"getter_domains":domains,"getter_domains_verified":True,"vptr_materializations":dict(refs),"vptr_data_refs":dict(datarefs),"vtable_got_candidates":{hx(k):v for k,v in got_candidates.items()},"indirect_vptr_candidates":dict(indirect),"vptr_store_candidates":stores,"first_member_offset_matches":member_matches,"array_calls":array_calls,"array_construction_windows":construction_windows,"array_store_call_matches":joined,"message_method_window":method_window,"message_indirect_dispatch_candidates":dispatch,"virtual_getter_dispatch_proof":dispatch_proof,"construction_callees":callees,"construction_import_proof":plt_proof,"message_format_proof":format_proof,"message_key_helpers":helpers,"message_key_helper_prefixes":helper_probes,"id_path_proof":id_proof,"representative_flag_proof":flag_proof,"photo_kind_resource_proof":photo_kind_proof,"final_initializer_cfg":final_cfg_proof,"receiver_origin_analysis":origin_report,"representative_origin_proof":representative_proof,"native_emulator_proof":emulator_proof,"bcsv_row_geometry":geometry,"runtime_mapping_probe":runtime_mapping_probe,"initializer_fixture_proof":fixture_proof,"full_kind_resolver_proof":resolver_proof,"formatter_argument_proof":formatter_argument_proof,"final_loaded_prefix_proof":final_prefix_proof,"final_kind_predicate_proof":predicate_proof,"special_formatter_argument_proof":special_proof,"dual_mapping_proof":dual_mapping_proof,"call_arguments":call_args,"member_ownership_verified":False,"runtime_verified":False}
    (a.out/"native-getters.json").write_text(json.dumps(report,indent=2)+"\n")
if __name__=="__main__":main()
