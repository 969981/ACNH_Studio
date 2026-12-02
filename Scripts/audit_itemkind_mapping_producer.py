#!/usr/bin/env python3
"""Independent ItemKind mapping producer reference audit; candidate evidence only.

Run with the same pinned upstream checkout as audit_remake_getter_windows.py.
The independent CI retains candidate evidence without authorizing promotion.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

BASE = 0x100000
ELF_SHA = "145903c25d37a7c90e8818440bcf462b3dca490e11e45cf435605ab00d709664"
NSO_SHA = "68c7fbeda353f8e4a283eac6a9b99e713e72a327048214bf6a4e7214616b87c1"

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--upstream", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    sys.path.insert(0, str(a.upstream / "Scripts"))
    from acnh303_r100_nso_decode import decode
    from acnh303_round11_elf_xref import adrp_target, add_imm
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    elf,nso,mapped,segments,raw,tags,rel = decode(a.upstream)
    sha=lambda b:hashlib.sha256(b).hexdigest()
    assert sha(elf)==ELF_SHA and sha(nso)==NSO_SHA
    start,code=mapped[0]
    get=lambda va:struct.unpack("<I",raw(va,4))[0]
    fmt=lambda va:f"0x{va+BASE:08X}"
    anchor=0x01ae1f50-BASE
    aw,lw=get(anchor),get(anchor+4)
    assert lw&0xffc00000==0xf9400000 and (lw>>5)&31==aw&31
    got=adrp_target(aw,anchor)+((lw>>10)&4095)*8
    assert got==0x04ac00c8
    relocation=rel.get(got,{})
    target=relocation.get("addend") if relocation.get("symbol")==0 and relocation.get("type") in ("RELR",1027) else None
    watched={got:"mapping_got"}
    if isinstance(target,int):watched[target]="relocated_mapping_address"
    # Also collect other relocated pointers to the same address. These
    # are candidate aliases, not proof of a producer or singleton identity.
    aliases=[]
    if isinstance(target,int):
        for slot,r in rel.items():
            if slot!=got and r.get("symbol")==0 and r.get("type") in ("RELR",1027) and r.get("addend")==target:
                watched[slot]="relocation_alias"
                aliases.append(fmt(slot))
    md=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    md.detail=True
    def window(lo,hi):
        lo=max(lo,start);hi=min(hi,start+len(code))
        return [{"va":fmt(i.address),"raw":bytes(i.bytes).hex(),"op":i.mnemonic+" "+i.op_str}
                for i in md.disasm(raw(lo,hi-lo),lo)]
    refs=[]
    watched_pages={x&~4095 for x in watched}
    # Exact adjacent ADRP + LDR/ADD pairs only. Nonadjacent dataflow,
    # indirect references and computed aliases remain outside this pass.
    for i,(w,) in enumerate(struct.iter_unpack("<I",code)):
        va=start+4*i
        if w&0x9f000000!=0x90000000 or i+1>=len(code)//4:continue
        page=adrp_target(w,va)
        if page not in watched_pages:continue
        q=struct.unpack_from("<I",code,4*i+4)[0]
        if (q>>5)&31!=w&31:continue
        access=None
        if q&0xffc00000==0xf9400000:
            dest=page+((q>>10)&4095)*8;access="load_pointer"
        elif q&0xffc00000==0xf9000000:
            dest=page+((q>>10)&4095)*8;access="store_pointer"
        else:
            info=add_imm(q)
            if not info:continue
            dest=page+info["imm"];access="address_materialization"
        if dest not in watched:continue
        context=window(va-32,va+100)
        refs.append({"site":fmt(va),"address":fmt(dest),"address_role":watched[dest],
            "access":access,"register":q&31,"context":context})
    assert any(r["site"]==fmt(anchor) and r["access"]=="load_pointer" for r in refs)
    # Classify exact straight-line consumers of mapping base pointers.
    # Follow only local fallthrough paths; never cross unknown calls or joins.
    from collections import Counter, defaultdict
    from capstone.arm64 import ARM64_OP_REG, ARM64_OP_MEM, ARM64_OP_IMM
    def norm(n):
        if n in ("fp","lr","wsp"):return {"fp":"x29","lr":"x30","wsp":"sp"}[n]
        return "x"+n[1:] if n.startswith("w") and n[1:].isdigit() else n
    access_counts=Counter()
    producers=[]
    escapes=[]
    reads=[]
    site_records=[]
    for ref in refs:
        va=int(ref["site"],16)-BASE
        if ref["address_role"]=="mapping_got" and ref["access"]=="load_pointer":
            initial_offset=0
        elif ref["address_role"]=="relocated_mapping_address" and ref["access"]=="address_materialization":
            initial_offset=0
        else:
            continue
        reg="x"+str(ref["register"])
        origins={reg:initial_offset}
        evidence=[];guards=[]
        for ins in md.disasm(raw(va+8,min(128,start+len(code)-(va+8))),va+8):
            m=ins.mnemonic;o=ins.operands
            prev=origins.copy()
            def rn(op):return norm(ins.reg_name(op.reg)) if op.type==ARM64_OP_REG else None
            if m in ("bl","blr"):
                args={r:prev[r] for r in prev if r in {"x"+str(i) for i in range(8)}}
                if args:
                    event={"anchor":ref["site"],"site":fmt(ins.address),"kind":"call_escape",
                        "op":m+" "+ins.op_str,"mapping_argument_offsets":args,"conditional_fallthrough_guards":list(guards),
                        "context":window(ins.address-24,ins.address+24)}
                    escapes.append(event);evidence.append(event);access_counts["call_escape"]+=1
                break
            if m in ("b","br","ret","eret"):break
            if m.startswith(("b.","cb","tb")):
                guards.append({"site":fmt(ins.address),"op":m+" "+ins.op_str,"edge":"fallthrough"})
                continue
            for op in o:
                if op.type!=ARM64_OP_MEM:continue
                base=norm(ins.reg_name(op.mem.base))
                if base not in prev:continue
                off=prev[base]+op.mem.disp
                indexed=bool(op.mem.index)
                kind="unknown_memory_access"
                if m.startswith(("str","stur","stp","stnp","stlr","stxr","stlxr")):kind="write"
                elif m.startswith(("ldr","ldur","ldp","ldnp","ldar","ldxr","ldaxr")):kind="read"
                event={"anchor":ref["site"],"site":fmt(ins.address),"kind":kind,
                    "op":m+" "+ins.op_str,"offset":off,"indexed":indexed,
                    "base":base,"conditional_fallthrough_guards":list(guards),"context":window(ins.address-20,ins.address+24)}
                evidence.append(event);access_counts[kind]+=1
                if kind=="write":
                    producers.append(event)
                elif kind=="read":reads.append(event)
            # Kill explicit register destinations. Retain base aliases only
            # for full-width MOV / immediate ADD / SUB; no load-derived alias.
            for r in ins.regs_access()[1]:origins.pop(norm(ins.reg_name(r)),None)
            if len(o)>=2 and o[0].type==ARM64_OP_REG:
                dst=rn(o[0]);src=rn(o[1])
                full=ins.reg_name(o[0].reg).startswith("x") or ins.reg_name(o[0].reg) in ("fp","lr","sp")
                if full and src in prev:
                    if m=="mov" and len(o)==2:origins[dst]=prev[src]
                    elif m in ("add","sub") and len(o)==3 and o[2].type==ARM64_OP_IMM:
                        imm=o[2].imm
                        if o[2].shift.value:imm<<=o[2].shift.value
                        origins[dst]=prev[src]+(imm if m=="add" else -imm)
            if not origins:break
        if evidence:site_records.append({"anchor":ref["site"],"events":evidence})
    # Deduplicate the same instruction reached from more than one anchor.
    def unique(rows):
        by={}
        for row in rows:
            key=(row["site"],row.get("offset"),row.get("indexed"),row["kind"])
            by.setdefault(key,row)
        return list(by.values())
    producers=unique(producers);reads=unique(reads);escapes=unique(escapes)
    exact_field_writes=[r for r in producers if not r["indexed"] and r["offset"] in (0,8)]
    # Prove that the known consumer was recovered by the new scanner.
    assert any(r["site"]=="0x01AE1F5C" and r["offset"]==0 for r in reads)
    assert any(r["site"]=="0x01AE1F68" and r["offset"]==8 for r in reads)
    classification={"reference_access_counts":dict(Counter(r["access"] for r in refs)),
        "observed_access_counts":dict(access_counts),"unique_read_sites":len(reads),
        "unique_write_sites":len(producers),"unique_escape_sites":len(escapes),
        "exact_count_or_pointer_write_candidates":exact_field_writes,
        "all_write_candidates":producers,"call_escape_candidates":escapes,
        "read_candidates":reads,"straight_line_evidence":site_records,
        "cross_branch_aliases_verified":False,"producer_verified":False}
    # Start from all matching page materializations, including those
    # with nonadjacent consumers and direct global +0/+4/+8 accesses.
    # Track a second origin for the u16 array loaded from mapping+8.
    assert target==0x05226ec0
    seeds=[]
    for i,(w,) in enumerate(struct.iter_unpack("<I",code)):
        va=start+4*i
        if w&0x9f000000==0x90000000:
            page=adrp_target(w,va)
            if page in watched_pages:seeds.append((va,w&31,page))
    page_events={}
    def event(site,seed,kind,op,offset,indexed,guards,**extra):
        key=(site,kind,offset,indexed)
        row={"site":fmt(site),"anchor":fmt(seed),"kind":kind,
            "op":op,"offset":offset,"indexed":indexed,
            "conditional_fallthrough_guards":list(guards),**extra}
        if key not in page_events:
            row["context"]=window(site-40,site+48)
            page_events[key]=row
    for va,reg,page in seeds:
        origins={"x"+str(reg):("address",page)}
        guards=[]
        for ins in md.disasm(raw(va+4,min(256,start+len(code)-(va+4))),va+4):
            m=ins.mnemonic;o=ins.operands;prev=origins.copy()
            def rn(op):return norm(ins.reg_name(op.reg)) if op.type==ARM64_OP_REG else None
            optext=m+" "+ins.op_str
            if m in ("bl","blr"):
                for r,(kind,value) in prev.items():
                    if r not in {"x"+str(i) for i in range(8)}:continue
                    if kind=="array" or (kind=="address" and target<=value<target+16):
                        event(ins.address,va,"array_call_escape" if kind=="array" else "mapping_call_escape",
                            optext,value if kind=="array" else value-target,False,guards,argument=r)
                # Callee saved origins can survive a call under AAPCS64;
                # the callee body is not assumed to preserve memory.
                origins={r:v for r,v in prev.items() if r in {"x"+str(i) for i in range(19,30)}}
                if not origins:break
                continue
            if m in ("b","br","ret","eret"):break
            if m.startswith(("b.","cb","tb")):
                guards.append({"site":fmt(ins.address),"op":optext,"edge":"fallthrough"})
                continue
            loaded={}
            for op in o:
                if op.type!=ARM64_OP_MEM:continue
                base=norm(ins.reg_name(op.mem.base))
                if base not in prev:continue
                kind,value=prev[base]
                addr=value+op.mem.disp
                indexed=bool(op.mem.index)
                store=m.startswith(("str","stur","stp","stnp","stlr","stxr","stlxr"))
                load=m.startswith(("ldr","ldur","ldp","ldnp","ldar","ldxr","ldaxr"))
                if kind=="address" and not indexed and addr==got and m in ("ldr","ldur") and rn(o[0]):
                    if ins.reg_name(o[0].reg).startswith("x"):
                        loaded[rn(o[0])]=("address",target)
                if kind=="address" and target<=addr<target+16:
                    if load or store:
                        event(ins.address,va,"global_write" if store else "global_read",optext,addr-target,indexed,guards)
                    if not indexed and addr==target+8 and m in ("ldr","ldur") and rn(o[0]):
                        if ins.reg_name(o[0].reg).startswith("x"):loaded[rn(o[0])]=("array",0)
                    # A pair store/load starting at +0 may also cover +8.
                    if not indexed and addr==target and m in ("stp","ldp") and len(o)>=3 and all(x.type==ARM64_OP_REG for x in o[:2]):
                        if all(ins.reg_name(x.reg).startswith("x") for x in o[:2]):
                            event(ins.address,va,"global_pair_write" if store else "global_pair_read",optext,8,False,guards)
                            if load:loaded[rn(o[1])]=("array",0)
                elif kind=="array" and (load or store):
                    event(ins.address,va,"array_write" if store else "array_read",optext,addr,indexed,guards)
            for r in ins.regs_access()[1]:origins.pop(norm(ins.reg_name(r)),None)
            origins.update(loaded)
            if len(o)>=2 and o[0].type==ARM64_OP_REG:
                dst=rn(o[0]);src=rn(o[1])
                full=ins.reg_name(o[0].reg).startswith("x") or ins.reg_name(o[0].reg) in ("fp","lr","sp")
                if full and src in prev:
                    kind,value=prev[src]
                    if m=="mov" and len(o)==2:origins[dst]=(kind,value)
                    elif m in ("add","sub") and len(o)==3 and o[2].type==ARM64_OP_IMM:
                        imm=o[2].imm << (o[2].shift.value or 0)
                        origins[dst]=(kind,value+(imm if m=="add" else -imm))
            if not origins:break
    events=list(page_events.values())
    page_writes=[r for r in events if r["kind"] in ("global_write","global_pair_write","array_write")]
    page_escapes=[r for r in events if r["kind"].endswith("_escape")]
    assert any(r["site"]=="0x01AE1F5C" and r["kind"]=="global_read" for r in events)
    assert any(r["site"]=="0x01AE1F6C" and r["kind"]=="array_read" for r in events)
    page_proof={"page_seed_count":len(seeds),"event_counts":dict(Counter(r["kind"] for r in events)),
        "global_write_candidates":[r for r in page_writes if r["kind"].startswith("global")],
        "array_write_candidates":[r for r in page_writes if r["kind"]=="array_write"],
        "escape_candidates":page_escapes,"all_events":events,
        "local_fallthrough_only":True,"interprocedural_producer_verified":False}
    print("REMAKE_MAPPING_PAGE_PRODUCER",json.dumps({k:v for k,v in page_proof.items() if k!="all_events"}))
    # Pin exact publication and element stores, then recover local CFG
    # windows, direct callers and candidate entry boundaries independently.
    from capstone.arm64 import ARM64_OP_IMM
    anchors={"count_publish":0x01a65248,"pointer_publish":0x01a65250,
        "element_publish":0x01a74618,"pointer_clear":0x01a684c8,"count_clear":0x01a684cc}
    encodings={"count_publish":"940300b9","pointer_publish":"800700f9",
        "element_publish":"48d92978","pointer_clear":"bf0600f9","count_clear":"bf0200b9"}
    for name,va in anchors.items():assert raw(va-BASE,4).hex()==encodings[name],name
    assert {(r["site"],r["offset"]) for r in page_proof["global_write_candidates"]}>={("0x01A65248",0),("0x01A65250",8)}
    assert any(r["site"]=="0x01A74618" and r["indexed"] for r in page_proof["array_write_candidates"])
    lifecycle_windows={"allocate_and_publish":(0x01a65150,0x01a65330),
        "array_element_producer":(0x01a74000,0x01a74640),
        "release_and_clear":(0x01a68488,0x01a684d4)}
    lifecycle={k:window(lo-BASE,hi-BASE) for k,(lo,hi) in lifecycle_windows.items()}
    # Record every nearby direct call and incoming B/BL, without guessing
    # function boundaries from the nearest prologue.
    incoming=defaultdict(list);outgoing=defaultdict(list)
    for i,(w,) in enumerate(struct.iter_unpack("<I",code)):
        va=start+4*i
        if w&0x7c000000!=0x14000000:continue
        imm=w&0x3ffffff
        if imm&0x2000000:imm-=0x4000000
        dest=va+imm*4
        for name,(lo,hi) in lifecycle_windows.items():
            if lo<=dest+BASE<hi and not lo<=va+BASE<hi:
                incoming[name].append({"site":fmt(va),"target":fmt(dest),"kind":"bl" if w&0x80000000 else "b"})
            if lo<=va+BASE<hi and w&0x80000000:
                outgoing[name].append({"site":fmt(va),"target":fmt(dest)})
    # Identify concrete field-hash constructions in the producer's window.
    # This is a candidate source until the reaching value of W8 is proven.
    hash_candidates=[]
    ops=lifecycle["array_element_producer"]
    for i,r in enumerate(ops):
        w=int.from_bytes(bytes.fromhex(r["raw"]),"little")
        if w&0x7f800000!=0x52800000:continue
        shift=(w>>21)&3
        if shift>1:continue
        for q in ops[i+1:i+9]:
            t=int.from_bytes(bytes.fromhex(q["raw"]),"little")
            if t&31!=w&31:continue
            if t&0x7f800000==0x72800000 and ((t>>21)&3)==1-shift:
                value=((w>>5)&65535)<<(16*shift)|((t>>5)&65535)<<(16*(1-shift))
                hash_candidates.append({"first":r["va"],"second":q["va"],"hash":f"{value:08X}","register":w&31})
                break
    lifecycle_proof={"verified_store_encodings":encodings,"store_addresses":{k:hex(v) for k,v in anchors.items()},
        "windows":lifecycle,"incoming_direct_branches":dict(incoming),"outgoing_direct_calls":dict(outgoing),
        "candidate_hash_constructions":hash_candidates,"producer_value_semantics_verified":False,
        "release_cfg_identity_verified":False,"production_loader_verified":False,"promotion_authorized":False}
    print("REMAKE_MAPPING_LIFECYCLE",json.dumps({k:v for k,v in lifecycle_proof.items() if k!="windows"}))
    print("REMAKE_MAPPING_ELEMENT_SOURCE",json.dumps(lifecycle["array_element_producer"][-120:]))
    print("REMAKE_MAPPING_ALLOCATION_WINDOW",json.dumps(lifecycle["allocate_and_publish"]))
    # Recover the upstream hash-field access, registry construction and
    # cache fast path before the previously verified result/store window.
    upstream_windows={
        "kind_field_descriptor":(0x01a73f80,0x01a74194),
        "registry_preparation":(0x01a74194,0x01a74340),
        "registry_ordering":(0x01a74340,0x01a74520),
        "registry_external_entry_a":(0x01a82a40,0x01a82a88),
        "registry_external_entry_b":(0x01a836c0,0x01a83710),
        "lookup_helper_entry":(0x01a88150,0x01a886d0)}
    source_windows={k:window(lo-BASE,hi-BASE) for k,(lo,hi) in upstream_windows.items()}
    w25_writes=[];stack_writes=[];registry_stores=[];field_reads=[]
    for label in ("kind_field_descriptor","registry_preparation","registry_ordering"):
        lo,hi=upstream_windows[label]
        for ins in md.disasm(raw(lo-BASE,hi-lo),lo-BASE):
            m=ins.mnemonic;o=ins.operands
            writes={norm(ins.reg_name(r)) for r in ins.regs_access()[1]}
            r={"site":fmt(ins.address),"raw":bytes(ins.bytes).hex(),"op":m+" "+ins.op_str,"window":label}
            if "x25" in writes:w25_writes.append(r)
            for op in o:
                if op.type!=ARM64_OP_MEM:continue
                base=norm(ins.reg_name(op.mem.base))
                if m.startswith(("str","stur","stp","stnp")):
                    q={**r,"base":base,"offset":op.mem.disp,"indexed":bool(op.mem.index)}
                    if base in ("sp","x29"):stack_writes.append(q)
                    else:registry_stores.append(q)
                elif m.startswith(("ldr","ldur","ldp")):
                    field_reads.append({**r,"base":base,"offset":op.mem.disp,"indexed":bool(op.mem.index)})
    assert any(r["hash"]=="5270EB75" for r in hash_candidates)
    source_proof={"windows":source_windows,"w25_write_candidates":w25_writes,
        "stack_write_candidates":stack_writes,"registry_store_candidates":registry_stores,
        "field_read_candidates":field_reads,"w25_full_reaching_definition_verified":False,
        "native_registry_constructor_verified":False}
    print("REMAKE_MAPPING_HASH_SOURCE",json.dumps({"w25_writes":w25_writes,
        "stack_writes":stack_writes,"registry_stores":registry_stores}))
    for name,rows in source_windows.items():
        print("REMAKE_MAPPING_UPSTREAM_WINDOW",name,json.dumps(rows))
    # Verify the native allocation-zeroing loop and hash-result publication
    # using original instructions with bounded synthetic memory.
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
    from unicorn.arm64_const import UC_ARM64_REG_X8,UC_ARM64_REG_X9,UC_ARM64_REG_X10,UC_ARM64_REG_X14,UC_ARM64_REG_X20,UC_ARM64_REG_X25,UC_ARM64_REG_X28,UC_ARM64_REG_X29,UC_ARM64_REG_SP,UC_ARM64_REG_PC
    emu=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    pages=set()
    def map_code(lo,hi):
        for p in range(lo&~4095,(hi+4095)&~4095,4096):
            if p in pages:continue
            emu.mem_map(p,4096);emu.mem_write(p,raw(p-BASE,4096));pages.add(p)
    map_code(0x01a65248,0x01a652e8)
    map_code(0x01a74520,0x01a7461c)
    mem=0x70000000
    emu.mem_map(mem,0x100000)
    mapping=mem+0x1000;array=mem+0x2000;frame=mem+0x10000;query=mem+0x12000;entries=mem+0x14000
    def put64(addr,value):emu.mem_write(addr,struct.pack("<Q",value))
    def put32(addr,value):emu.mem_write(addr,struct.pack("<I",value))
    zero_cases=[]
    for count in (1,2,3,4,5,7,8,9,188,189,11178):
        emu.mem_write(array-8,b"\xa5"*(2*count+16))
        emu.mem_write(mapping,struct.pack("<IIQ",count,0x12345678,array))
        emu.reg_write(UC_ARM64_REG_X28,mapping)
        emu.reg_write(UC_ARM64_REG_X10,count)
        emu.emu_start(0x01a65270,0x01a652e8,count=count*20+128)
        assert emu.reg_read(UC_ARM64_REG_PC)==0x01a652e8
        assert bytes(emu.mem_read(array-8,2*count+16))==b"\xa5"*8+b"\0"*(2*count)+b"\xa5"*8
        assert bytes(emu.mem_read(mapping,16))==struct.pack("<IIQ",count,0x12345678,array)
        zero_cases.append({"count":count,"zero_bytes":2*count,"guards_unchanged":True})
    # The source record's +4 member is read, bounded to 0..188,
    # and stored in the local stack slot by the original code.
    # Supply a one-record hit at query[0], plus a mismatched-hash case
    # and a matched but out-of-range index. This is not a live registry.
    from unicorn.arm64_const import UC_ARM64_REG_X13,UC_ARM64_REG_X19
    got_page=0x04bbf000
    emu.mem_map(got_page,4096)
    put64(got_page+0xe88,mem+0x18000)
    cache_page=0x05312000
    emu.mem_map(cache_page,4096)
    hash_cases=[]
    for wanted,stored,index,expected in ((0xa173137d,0xa173137d,116,116),
        (0xa173137d,0xa173137d,0,0),(0xa173137d,0xa173137d,188,188),
        (0xa173137d,0xa173137d,189,0),(0xa173137d,0x11111111,116,0)):
        put64(query,entries);put32(entries,stored);put32(entries+4,index)
        emu.mem_write(frame-12,b"\xff"*4)
        emu.reg_write(UC_ARM64_REG_X8,query)
        emu.reg_write(UC_ARM64_REG_X25,wanted)
        emu.reg_write(UC_ARM64_REG_X29,frame)
        emu.reg_write(UC_ARM64_REG_X19,mem+0x20000)
        emu.reg_write(UC_ARM64_REG_X20,mem+0x20000)
        emu.emu_start(0x01a74520,0x01a74598,count=128)
        assert emu.reg_read(UC_ARM64_REG_PC)==0x01a74598
        result=struct.unpack("<I",bytes(emu.mem_read(frame-12,4)))[0]
        assert result==expected,(wanted,stored,index,result,expected)
        hash_cases.append({"wanted":hex(wanted),"stored":hex(stored),"source_index":index,"actual":result})
    # Expand the verified hash-result and physical-row publication paths
    # to every original ItemParam row.  The hash registry is built from
    # CRC32 of original ItemKind name bytes; it is still a synthetic registry,
    # not a claim that the original registry constructor was executed.
    import zlib
    nca=a.upstream/"e10617820db06889e1638499478da0de_NCA"/"1"/"Bcsv"
    def bcsv_table(path):
        blob=path.read_bytes()
        count,stride,n=struct.unpack_from("<IIH",blob)
        header=28 if blob[10] else 12
        descriptors=dict(struct.unpack_from("<II",blob,header+8*i) for i in range(n))
        first=header+n*8
        assert first+count*stride<=len(blob)
        return blob,count,stride,descriptors,first
    kb,kcount,kstride,kfields,kfirst=bcsv_table(nca/"ItemKind.bcsv")
    ib,icount,istride,ifields,ifirst=bcsv_table(nca/"ItemParam.bcsv")
    assert sha(kb)=="5c0f6c574422ddd71e26d7fcc5b8ec80305c606d8f7d4216ea3d2a74f28ce9df"
    assert sha(ib)=="9f31230158ab9ace881fe6e5c64579e206f5318646d8d77d8ac7c197abed3609"
    assert (kcount,kstride,icount,istride)==(189,152,11178,548)
    assert kfields[0x87bf00e8]==53
    hashes={}
    for idx in range(kcount):
        off=kfirst+idx*kstride+kfields[0x87bf00e8]
        name=kb[off:kfirst+(idx+1)*kstride].split(b"\0",1)[0]
        h=zlib.crc32(name)
        assert h not in hashes,(idx,h)
        hashes[h]=idx
    assert hashes[0xa173137d]==116
    # Original static name table is addressed by X28 + X25*8 + 0x1260.
    # Derive the address from the two instructions, and validate each
    # relocation before reading the original NUL-terminated name.
    w,q=struct.unpack("<II",raw(0x01a741ec-BASE,8))
    table_base=adrp_target(w,0x01a741ec-BASE)+add_imm(q)["imm"]+0x1260
    assert table_base+BASE==0x04a1dd80
    static_names=[];name_differences=[]
    for idx in range(kcount):
        slot=table_base+idx*8
        r=rel.get(slot)
        assert r and r.get("symbol")==0 and r.get("type") in ("RELR",1027), (idx,fmt(slot),r)
        ptr=r["addend"]
        name=bytearray()
        for off in range(256):
            c=raw(ptr+off,1)
            if c==b"\0":break
            name.extend(c)
        else:raise AssertionError(("unterminated original name",idx,fmt(ptr)))
        name=bytes(name)
        off=kfirst+idx*kstride+kfields[0x87bf00e8]
        bcsv_name=kb[off:kfirst+(idx+1)*kstride].split(b"\0",1)[0]
        if name!=bcsv_name:name_differences.append({"index":idx,"static":name.decode(),"bcsv":bcsv_name.decode()})
        static_names.append((idx,ptr,name))
    # The first native registry is Japanese, not the BCSV English keys.
    assert len(static_names)==189 and static_names[116][2]=="ブロマイド".encode()
    assert len(name_differences)==189
    aw,lw=struct.unpack("<II",raw(0x01a8822c-BASE,8))
    helper_got=adrp_target(aw,0x01a8822c-BASE)+((lw>>10)&4095)*8
    assert helper_got==0x04ab8f90
    helper_rel=rel[helper_got]
    assert helper_rel.get("symbol")==0 and helper_rel.get("type") in ("RELR",1027)
    english_table=helper_rel["addend"]+0x830
    english_names=[];english_differences=[]
    for idx in range(kcount):
        r=rel[english_table+8*idx]
        assert r.get("symbol")==0 and r.get("type") in ("RELR",1027)
        ptr=r["addend"]
        name=bytearray()
        for off in range(256):
            c=raw(ptr+off,1)
            if c==b"\0":break
            name.extend(c)
        else:raise AssertionError(("unterminated helper name",idx,fmt(ptr)))
        name=bytes(name)
        off=kfirst+idx*kstride+kfields[0x87bf00e8]
        expected=kb[off:kfirst+(idx+1)*kstride].split(b"\0",1)[0]
        if name!=expected:english_differences.append({"index":idx,"helper":name.decode(),"bcsv":expected.decode()})
        english_names.append({"index":idx,"source_pointer":fmt(ptr),"name":name.decode(),"crc32":f"{zlib.crc32(name):08X}"})
    print("REMAKE_MAPPING_NAMESPACE_PROOF",json.dumps({"japanese_count":len(static_names),
        "japanese_english_differences":len(name_differences),"helper_got":fmt(helper_got),
        "helper_table":fmt(english_table),"helper_bcsv_matches":kcount-len(english_differences),
        "helper_differences":english_differences,"itemparam_header_flag_0b":ib[11],
        "itemkind_header_flag_0b":kb[11]}),flush=True)
    assert not english_differences,english_differences
    # Execute original CRC32B loop and the paired registry record store,
    # not a Python-generated hash value. Start at the source-name load;
    # stop after the actual STP publishes hash and original loop index.
    from unicorn.arm64_const import UC_ARM64_REG_X23,UC_ARM64_REG_X21
    map_code(0x01a742b4,0x01a74310)
    name_mem=mem+0x30000;native_records=mem+0x40000
    ptr_array=mem+0x41000;registry_header=mem+0x42000
    emu.mem_write(native_records,b"\xa5"*(kcount*8))
    emu.mem_write(ptr_array,b"\0"*(kcount*8))
    emu.mem_write(registry_header,struct.pack("<IIQ",0,kcount,ptr_array))
    native_hash_cases=[]
    for idx,ptr,name in static_names:
        emu.mem_write(name_mem,name+b"\0")
        emu.reg_write(UC_ARM64_REG_X23,name_mem)
        emu.reg_write(UC_ARM64_REG_X25,idx)
        emu.reg_write(UC_ARM64_REG_X19,native_records)
        emu.reg_write(UC_ARM64_REG_X21,registry_header)
        emu.emu_start(0x01a742b4,0x01a74310,count=2048)
        assert emu.reg_read(UC_ARM64_REG_PC)==0x01a74310,(idx,"did not publish")
        actual_hash,actual_idx=struct.unpack("<II",bytes(emu.mem_read(native_records+8*idx,8)))
        assert (actual_hash,actual_idx)==(zlib.crc32(name),idx)
        assert struct.unpack("<Q",bytes(emu.mem_read(ptr_array+8*idx,8)))[0]==native_records+8*idx
        native_hash_cases.append({"index":idx,"source_pointer":fmt(ptr),"name":name.decode(),"hash":f"{actual_hash:08X}"})
    assert struct.unpack("<I",bytes(emu.mem_read(registry_header,4)))[0]==kcount
    native_hash_blob=bytes(emu.mem_read(native_records,kcount*8))
    registry_proof={"static_pointer_table":fmt(table_base),"original_japanese_names":len(static_names),"helper_english_name_matches":kcount-len(english_differences),"helper_english_names":english_names,
        "original_crc_record_publication_cases":len(native_hash_cases),
        "record_bytes":len(native_hash_blob),"record_sha256":sha(native_hash_blob),
        "name_differences":name_differences,"records":native_hash_cases,
        "synthetic_registry_allocation":True,"full_native_registry_constructor_verified":False,
        "promotion_authorized":False}
    print("REMAKE_MAPPING_NATIVE_HASH_RECORDS",json.dumps({k:v for k,v in registry_proof.items() if k!="records"}))
    a.out.parent.mkdir(parents=True,exist_ok=True)
    # Run the original sort over the native Japanese hash records.
    map_code(0x01a74338,0x01a74598)
    put32(cache_page+0x5c8,kcount);put32(cache_page+0x5cc,kcount)
    put64(cache_page+0x5d0,ptr_array)
    emu.reg_write(UC_ARM64_REG_X9,kcount)
    emu.emu_start(0x01a743b0,0x01a74338,count=2000000)
    assert emu.reg_read(UC_ARM64_REG_PC)==0x01a74338
    sorted_ptrs=struct.unpack("<"+"Q"*kcount,bytes(emu.mem_read(ptr_array,kcount*8)))
    sorted_records=[struct.unpack("<II",bytes(emu.mem_read(p,8))) for p in sorted_ptrs]
    assert sorted_records==sorted(struct.iter_unpack("<II",native_hash_blob))
    assert len(set(sorted_ptrs))==kcount
    for idx,ptr,name in static_names:
        h=zlib.crc32(name)
        emu.reg_write(UC_ARM64_REG_X25,h)
        emu.reg_write(UC_ARM64_REG_X29,frame)
        emu.reg_write(UC_ARM64_REG_X19,cache_page)
        emu.reg_write(UC_ARM64_REG_X20,cache_page)
        emu.emu_start(0x01a74350,0x01a74598,count=2048)
        assert emu.reg_read(UC_ARM64_REG_PC)==0x01a74598
        actual=struct.unpack("<I",bytes(emu.mem_read(frame-12,4)))[0]
        assert actual==idx,(idx,h,actual)
    registry_proof["native_sort_records"]=kcount
    registry_proof["native_binary_search_cases"]=kcount
    print("REMAKE_MAPPING_JAPANESE_SORT_LOOKUP",json.dumps({"sort_records":kcount,
        "lookup_cases":kcount,"namespace":"Japanese","sorted_records_verified":True}))
    (a.out.parent/"kind-japanese-hash-records.u32le").write_bytes(native_hash_blob)
    (a.out.parent/"kind-japanese-hash-sorted.u32le").write_bytes(b"".join(struct.pack("<II",*r) for r in sorted_records))

    # English registry: original CRC32B, STP, pointer publication, sort.
    # Run the whole lookup function on the already initialized registry,
    # with a null fallback string argument as in the original BCSV caller.
    from unicorn.arm64_const import UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X22,UC_ARM64_REG_X24,UC_ARM64_REG_X27,UC_ARM64_REG_X30
    map_code(0x01a88150,0x01a88698)
    en_page=0x05311000
    emu.mem_map(en_page,4096)
    en_records=mem+0x44000;en_ptrs=mem+0x45000
    en_header=en_page+0x9c0
    emu.mem_write(en_header,struct.pack("<IIQ",0,kcount,en_ptrs))
    emu.mem_write(en_records,b"\xa5"*(kcount*8))
    emu.mem_write(en_ptrs,b"\0"*(kcount*8))
    for rec in english_names:
        idx=rec["index"];name=rec["name"].encode()
        emu.mem_write(name_mem,name+b"\0")
        emu.reg_write(UC_ARM64_REG_X22,name_mem)
        emu.reg_write(UC_ARM64_REG_X24,en_records)
        emu.reg_write(UC_ARM64_REG_X27,idx)
        emu.reg_write(UC_ARM64_REG_X28,en_header)
        emu.emu_start(0x01a882b0,0x01a88304,count=2048)
        assert emu.reg_read(UC_ARM64_REG_PC)==0x01a88304
        actual=struct.unpack("<II",bytes(emu.mem_read(en_records+8*idx,8)))
        assert actual==(int(rec["crc32"],16),idx)
        assert struct.unpack("<Q",bytes(emu.mem_read(en_ptrs+8*idx,8)))[0]==en_records+8*idx
    assert struct.unpack("<I",bytes(emu.mem_read(en_header,4)))[0]==kcount
    en_blob=bytes(emu.mem_read(en_records,kcount*8))
    emu.reg_write(UC_ARM64_REG_X9,kcount)
    emu.emu_start(0x01a883c0,0x01a8833c,count=2000000)
    assert emu.reg_read(UC_ARM64_REG_PC)==0x01a8833c
    en_sorted_ptrs=struct.unpack("<"+"Q"*kcount,bytes(emu.mem_read(en_ptrs,kcount*8)))
    en_sorted=[struct.unpack("<II",bytes(emu.mem_read(p,8))) for p in en_sorted_ptrs]
    assert en_sorted==sorted(struct.iter_unpack("<II",en_blob))
    assert len(set(en_sorted_ptrs))==kcount
    # Guard bytes model an initialized registry, not a native init call.
    for off in (0xfb8,0xfc0,0x9bc):emu.mem_write(en_page+off,b"\x01")
    lookup_sp=mem+0x80000;lookup_stop=mem+0x90000
    def english_lookup(h):
        emu.reg_write(UC_ARM64_REG_X0,h)
        emu.reg_write(UC_ARM64_REG_X1,0)
        emu.reg_write(UC_ARM64_REG_SP,lookup_sp)
        emu.reg_write(UC_ARM64_REG_X30,lookup_stop)
        emu.emu_start(0x01a88150,lookup_stop,count=2048)
        assert emu.reg_read(UC_ARM64_REG_PC)==lookup_stop,(hex(h),hex(emu.reg_read(UC_ARM64_REG_PC)))
        assert emu.reg_read(UC_ARM64_REG_SP)==lookup_sp
        return emu.reg_read(UC_ARM64_REG_X0)&0xffffffff
    for h,idx in struct.iter_unpack("<II",en_blob):
        emu.mem_write(en_page+0x9b0,b"\0")
        assert english_lookup(h)==idx,(hex(h),idx,"cold")
        assert english_lookup(h)==idx,(hex(h),idx,"warm")
    misses=[h for h in (0,1,0xffffffff) if h not in hashes]
    for h in misses:assert english_lookup(h)==0xffffffff,(h,"missing")
    registry_proof["english_native_publication_cases"]=kcount
    registry_proof["english_native_sort_records"]=kcount
    registry_proof["english_full_lookup_cases"]=kcount*2
    registry_proof["english_negative_cases"]=len(misses)
    registry_proof["english_record_sha256"]=sha(en_blob)
    (a.out.parent/"kind-english-hash-records.u32le").write_bytes(en_blob)
    (a.out.parent/"kind-english-hash-sorted.u32le").write_bytes(b"".join(struct.pack("<II",*r) for r in en_sorted))
    print("REMAKE_MAPPING_ENGLISH_SORT_LOOKUP",json.dumps({"publication":kcount,"sort_records":kcount,
        "cold_lookup":kcount,"warm_lookup":kcount,"negative":len(misses),"record_sha256":sha(en_blob),
        "initialized_registry_fixture":True}),flush=True)
    bcsv_addr=0x71000000
    emu.mem_map(bcsv_addr,(len(ib)+4095)&~4095)
    emu.mem_write(bcsv_addr,ib)
    got_mapping_page=0x04bc0000
    emu.mem_map(got_mapping_page,4096)
    put64(got_mapping_page+0xc8,mapping)
    emu.mem_write(array-8,b"\xa5"*8+b"\0"*(2*icount)+b"\xa5"*8)
    emu.mem_write(mapping,struct.pack("<IIQ",icount,0x12345678,array))
    # Read the original field bytes directly, then execute both the
    # hash-result handling and the original row-index/write instructions.
    # This deliberately does not simulate the earlier descriptor lookup
    # or native hash registry search/constructor.
    sp=mem+0x1f000
    emu.reg_write(UC_ARM64_REG_SP,sp)
    expected_indices=[];unknown=[];photo_count=0
    for idx in range(icount):
        off=ifirst+idx*istride
        row=bcsv_addr+off
        assert struct.unpack_from("<I",ib,off)[0]==off
        h=struct.unpack_from("<I",ib,off+ifields[0x5270eb75])[0]
        expected=hashes.get(h,0)
        if h not in hashes:unknown.append({"row":idx,"hash":f"{h:08X}"})
        if h==0xa173137d:photo_count+=1
        put64(query,entries);put32(entries,h if h in hashes else h^0xffffffff);put32(entries+4,expected)
        emu.reg_write(UC_ARM64_REG_X8,query)
        emu.reg_write(UC_ARM64_REG_X25,h)
        emu.reg_write(UC_ARM64_REG_X29,frame)
        emu.reg_write(UC_ARM64_REG_X19,mem+0x20000)
        emu.reg_write(UC_ARM64_REG_X20,mem+0x20000)
        emu.reg_write(UC_ARM64_REG_X14,row)
        put64(sp+8,row)
        emu.emu_start(0x01a74520,0x01a7461c,count=256)
        assert emu.reg_read(UC_ARM64_REG_PC)==0x01a7461c,(idx,h)
        actual=struct.unpack("<H",bytes(emu.mem_read(array+idx*2,2)))[0]
        assert actual==expected,(idx,h,actual,expected)
        expected_indices.append(expected)
    result_bytes=bytes(emu.mem_read(array,icount*2))
    assert result_bytes==struct.pack("<"+"H"*icount,*expected_indices)
    assert photo_count==479
    assert bytes(emu.mem_read(array-8,8))==bytes(emu.mem_read(array+2*icount,8))==b"\xa5"*8
    assert bytes(emu.mem_read(bcsv_addr,len(ib)))==ib
    # Execute the actual BCSV descriptor path and its original BL to
    # the English lookup helper, then publish the original row index.
    # Pre-initialize descriptor-cache storage to avoid external memset;
    # the first descriptor scan must recover the field offset itself.
    map_code(0x01a74000,0x01a7461c)
    descriptor_cache=mem+0x50000
    emu.mem_write(descriptor_cache,b"\xff"*0x1ac)
    put64(got_page+0xe90,descriptor_cache)
    descriptor_flag=mem+0x18000
    emu.mem_write(descriptor_flag,b"\x01")
    emu.mem_write(array-8,b"\xa5"*8+b"\0"*(2*icount)+b"\xa5"*8)
    emu.mem_write(en_page+0x9b0,b"\0")
    emu.ctl_flush_tb()
    for idx in range(icount):
        row=bcsv_addr+ifirst+idx*istride
        emu.reg_write(UC_ARM64_REG_SP,sp)
        emu.reg_write(UC_ARM64_REG_X29,frame)
        emu.reg_write(UC_ARM64_REG_X14,row)
        emu.reg_write(UC_ARM64_REG_X13,descriptor_flag)
        emu.reg_write(UC_ARM64_REG_X8,struct.unpack("<I",bytes(emu.mem_read(row,4)))[0])
        put64(sp+8,row)
        emu.emu_start(0x01a74000,0x01a7461c,count=4096)
        assert emu.reg_read(UC_ARM64_REG_PC)==0x01a7461c,(idx,hex(emu.reg_read(UC_ARM64_REG_PC)))
        actual=struct.unpack("<H",bytes(emu.mem_read(array+idx*2,2)))[0]
        assert actual==expected_indices[idx],(idx,actual,expected_indices[idx])
    linked_bytes=bytes(emu.mem_read(array,icount*2))
    assert linked_bytes==result_bytes
    assert struct.unpack("<I",bytes(emu.mem_read(descriptor_cache+0x6c,4)))[0]==ifields[0x5270eb75]
    assert bytes(emu.mem_read(array-8,8))==bytes(emu.mem_read(array+2*icount,8))==b"\xa5"*8
    assert bytes(emu.mem_read(bcsv_addr,len(ib)))==ib
    linked_proof={"rows":icount,"native_descriptor_cache_offset":ifields[0x5270eb75],
        "native_english_lookup_called":True,"output_sha256":sha(linked_bytes),
        "previous_mapping_bytes_equal":True,"native_registry_records":kcount,
        "synthetic_initialized_registry_and_allocation":True,"promotion_authorized":False}
    print("REMAKE_MAPPING_LINKED_ALL_ROWS",json.dumps(linked_proof),flush=True)
    (a.out.parent/"mapping-indices-native-english.u16le").write_bytes(linked_bytes)
    mapping_execution={"linked_native_english_mapping":linked_proof,"rows":icount,"photo_rows":photo_count,"registry_records":kcount,
        "unknown_crc_rows":unknown,"all_output_indices_equal":True,
        "output_sha256":sha(result_bytes),"original_bcsv_bytes_unchanged":True,
        "array_guards_unchanged":True,"synthetic_crc_registry":True,
        "original_hash_registry_constructor_verified":False,"promotion_authorized":False}
    print("REMAKE_MAPPING_ALL_ROWS",json.dumps({k:v for k,v in mapping_execution.items() if k!="unknown_crc_rows"}))
    a.out.parent.mkdir(parents=True,exist_ok=True)
    (a.out.parent/"mapping-indices.u16le").write_bytes(result_bytes)
    execution_proof={"zero_loop_cases":zero_cases,"hash_record_cases":hash_cases,"all_rows_mapping":mapping_execution,"native_hash_records":registry_proof,
        "original_instructions":True,"synthetic_query_registry":True,
        "full_loader_verified":False,"promotion_authorized":False}
    print("REMAKE_MAPPING_PRODUCER_EMULATION",json.dumps(execution_proof))
    report={"schema":"acnh-itemkind-mapping-producer-candidates-v10","elf_sha256":ELF_SHA,
        "nso_sha256":NSO_SHA,"reader_anchor":fmt(anchor),"got":fmt(got),
        "relocation":relocation,"relocated_target":fmt(target) if isinstance(target,int) else None,
        "relocation_aliases":aliases,"adjacent_references":refs,"consumer_classification":classification,"page_origin_classification":page_proof,"lifecycle_proof":lifecycle_proof,"hash_source_proof":source_proof,"producer_execution_proof":execution_proof,
        "producer_verified":False,"runtime_mapping_verified":False,"promotion_authorized":False}
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text(json.dumps(report,indent=2)+"\n",encoding="utf8")
    print("REMAKE_MAPPING_PRODUCER_CLASSIFICATION",json.dumps({k:v for k,v in classification.items() if k not in ("all_write_candidates","call_escape_candidates","read_candidates","straight_line_evidence")}))
    print(json.dumps({"got":report["got"],"target":report["relocated_target"],
        "references":len(refs),"aliases":len(aliases),"producer_verified":False}))

if __name__=="__main__":
    main()
