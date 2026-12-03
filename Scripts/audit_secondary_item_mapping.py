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
    anchor=0x01b03364-BASE
    aw,lw=get(anchor),get(anchor+4)
    assert lw&0xffc00000==0xf9400000 and (lw>>5)&31==aw&31
    got=adrp_target(aw,anchor)+((lw>>10)&4095)*8
    assert got==0x04ac0048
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
    from collections import Counter, defaultdict
    from capstone.arm64 import ARM64_OP_REG, ARM64_OP_MEM, ARM64_OP_IMM
    def norm(n):
        if n in ("fp","lr","wsp"):return {"fp":"x29","lr":"x30","wsp":"sp"}[n]
        return "x"+n[1:] if n.startswith("w") and n[1:].isdigit() else n
    watched_pages={x&~4095 for x in watched}
    # Start from all matching page materializations, including those
    # with nonadjacent consumers and direct global +0/+4/+8 accesses.
    # Track a second origin for the u16 array loaded from mapping+8.
    assert target==0x05226d48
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
    assert any(r["site"]=="0x01B03374" and r["kind"]=="global_read" for r in events)
    assert any(r["site"]=="0x01B03384" and r["kind"]=="array_read" for r in events)
    page_proof={"page_seed_count":len(seeds),"event_counts":dict(Counter(r["kind"] for r in events)),
        "global_write_candidates":[r for r in page_writes if r["kind"].startswith("global")],
        "array_write_candidates":[r for r in page_writes if r["kind"]=="array_write"],
        "escape_candidates":page_escapes,"all_events":events,
        "local_fallthrough_only":True,"interprocedural_producer_verified":False}
    print("REMAKE_SECONDARY_MAPPING_PAGE_PRODUCER",json.dumps({k:v for k,v in page_proof.items() if k!="all_events"}))
    # Extended producer windows for the source field hash and name table.
    candidates=[]
    for r in page_writes:
        if r["kind"]!="array_write" or not r["indexed"]:continue
        va=int(r["site"],16)-BASE
        rows=window(va-0x700,va+0x100)
        hashes=[]
        for i,row in enumerate(rows):
            w=int.from_bytes(bytes.fromhex(row["raw"]),"little")
            if w&0x7f800000!=0x52800000:continue
            shift=(w>>21)&3
            if shift>1:continue
            for q in rows[i+1:i+9]:
                z=int.from_bytes(bytes.fromhex(q["raw"]),"little")
                if z&31!=w&31:continue
                if z&0x7f800000==0x72800000 and ((z>>21)&3)==1-shift:
                    value=((w>>5)&65535)<<(16*shift)|((z>>5)&65535)<<(16*(1-shift))
                    hashes.append({"first":row["va"],"second":q["va"],"hash":f"{value:08X}"})
                    break
        candidates.append({"store":r["site"],"hash_candidates":hashes,"window":rows})
        print("REMAKE_SECONDARY_MAPPING_SOURCE",json.dumps({"store":r["site"],"hash_candidates":hashes}),flush=True)
    # Recover the complete producer window and helper calls around the
    # actual indexed publication, without assigning an invented enum name.
    source_windows={"field_read":(0x01a6be90,0x01a6c030),
        "registry_construction":(0x01a6c030,0x01a6c230),
        "registry_ordering":(0x01a6c230,0x01a6c440),
        "row_publication":(0x01a6c440,0x01a6c4b4),
        "next_field":(0x01a6c4b4,0x01a6c610),
        "allocation":(0x01a641d0,0x01a642f0)}
    original_windows={k:window(lo-BASE,hi-BASE) for k,(lo,hi) in source_windows.items()}
    for name,rows in original_windows.items():
        print("REMAKE_SECONDARY_MAPPING_WINDOW",name,json.dumps(rows),flush=True)
    # Recover candidate pointers actually materialized in the constructor.
    # Both direct ADRP/ADD and relocation-backed ADRP/LDR are recorded.
    pointer_candidates=[]
    lo,hi=source_windows["registry_construction"]
    for va in range(lo-BASE,hi-BASE,4):
        w=get(va)
        if w&0x9f000000!=0x90000000:continue
        page=adrp_target(w,va);reg=w&31
        for at in range(va+4,min(va+40,hi-BASE),4):
            q=get(at)
            if (q>>5)&31!=reg:continue
            ai=add_imm(q)
            if ai:
                dest=page+ai["imm"]
                pointer_candidates.append({"site":fmt(va),"use":fmt(at),"kind":"direct","address":fmt(dest)})
            elif q&0xffc00000==0xf9400000:
                slot=page+((q>>10)&4095)*8
                r=rel.get(slot,{})
                pointer_candidates.append({"site":fmt(va),"use":fmt(at),"kind":"got","address":fmt(slot),
                    "target":fmt(r["addend"]) if isinstance(r.get("addend"),int) and r.get("symbol")==0 else None})
    print("REMAKE_SECONDARY_REGISTRY_POINTERS",json.dumps(pointer_candidates),flush=True)
    # Correlate candidate hash constants with the original ItemParam descriptors.
    b=(a.upstream/"e10617820db06889e1638499478da0de_NCA"/"1"/"Bcsv"/"ItemParam.bcsv").read_bytes()
    count,stride,n=struct.unpack_from("<IIH",b)
    header=28 if b[10] else 12
    fields={f"{h:08X}":off for h,off in (struct.unpack_from("<II",b,header+8*i) for i in range(n))}
    matches=[{"store":c["store"],**h,"field_offset":fields[h["hash"]]} for c in candidates for h in c["hash_candidates"] if h["hash"] in fields]
    print("REMAKE_SECONDARY_MAPPING_FIELD_CANDIDATES",json.dumps(matches),flush=True)
    assert fields["F1246E5F"]==48 and fields["DAF0238C"]==52
    assert count==11178 and stride==548
    first=header+8*n
    field_histograms={}
    for h in ("F1246E5F","DAF0238C"):
        vals=Counter(struct.unpack_from("<I",b,first+i*stride+fields[h])[0] for i in range(count))
        field_histograms[h]={"distinct":len(vals),"counts":{f"{key:08X}":val for key,val in sorted(vals.items())}}
    photo_rows=[]
    for i in range(count):
        off=first+i*stride
        if struct.unpack_from("<I",b,off+fields["5270EB75"])[0]==0xa173137d:
            photo_rows.append({"index":i,"id":struct.unpack_from("<H",b,off+fields["54706054"])[0],
                "secondary_hash":f'{struct.unpack_from("<I",b,off+48)[0]:08X}'})
    assert len(photo_rows)==479
    print("REMAKE_SECONDARY_FIELD_HISTOGRAMS",json.dumps(field_histograms),flush=True)
    print("REMAKE_SECONDARY_PHOTO_HASHES",json.dumps({"rows":len(photo_rows),
        "distinct":dict(Counter(r["secondary_hash"] for r in photo_rows)),
        "representative":next(r for r in photo_rows if r["id"]==6426)}),flush=True)

    # Read the actual Japanese table using the relocated GOT + 0x7f8
    # reference, and locate the distinct English helper's static names.
    import zlib
    def read_name(slot):
        r=rel.get(slot,{})
        if r.get("symbol")!=0 or r.get("type") not in ("RELR",1027):return None
        ptr=r.get("addend")
        if not isinstance(ptr,int):return None
        try:
            data=bytearray()
            for i in range(128):
                ch=raw(ptr+i,1)
                if not ch or ch==bytes(1):break
                data.extend(ch)
            else:return None
            name=data.decode("utf8")
            if not name or not all(c.isprintable() for c in name):return None
            return {"pointer":fmt(ptr),"name":name,"crc32":f"{zlib.crc32(data):08X}"}
        except (ValueError,KeyError,IndexError,UnicodeError,AssertionError,struct.error):return None
    jp_base=rel[0x04abcbe8]["addend"]+0x7f8
    assert jp_base+BASE==0x0499c970
    japanese=[]
    for i in range(82):
        rec=read_name(jp_base+8*i)
        assert rec,(i,fmt(jp_base+8*i))
        japanese.append({"index":i,**rec})
    print("REMAKE_SECONDARY_JAPANESE_NAMES",json.dumps(japanese),flush=True)
    helper_rows=window(0x01a86140-BASE,0x01a867c0-BASE)
    print("REMAKE_SECONDARY_ENGLISH_HELPER",json.dumps(helper_rows),flush=True)
    # Candidate tables must be grounded in a relocated pointer referenced
    # by the English helper. Enumerate its observed indexed LDR offsets;
    # score complete 82-entry string tables against the original CRC field.
    helper_refs=[];helper_offsets=set()
    for va in range(0x01a86140-BASE,0x01a867c0-BASE,4):
        w=get(va)
        if w&0xffc00000==0xf9400000:helper_offsets.add(((w>>10)&4095)*8)
        if w&0x9f000000!=0x90000000:continue
        page=adrp_target(w,va)
        for at in range(va+4,min(va+48,0x01a867c0-BASE),4):
            q=get(at)
            if q&0xffc00000!=0xf9400000 or (q>>5)&31!=w&31:continue
            slot=page+((q>>10)&4095)*8
            r=rel.get(slot,{})
            if r.get("symbol")==0 and r.get("type") in ("RELR",1027) and isinstance(r.get("addend"),int):
                helper_refs.append({"site":fmt(va),"use":fmt(at),"got":fmt(slot),"target":r["addend"]})
    observed=Counter(struct.unpack_from("<I",b,first+i*stride+48)[0] for i in range(count))
    english_candidates=[];seen_tables=set()
    for ref in helper_refs:
        for off in helper_offsets:
            base=ref["target"]+off
            if base in seen_tables:continue
            seen_tables.add(base)
            if not all(base+8*i in rel for i in range(82)):continue
            names=[]
            for i in range(82):
                rec=read_name(base+8*i)
                if not rec or not rec["name"].isascii():break
                names.append({"index":i,**rec})
            if len(names)!=82:continue
            crc={int(r["crc32"],16):r["index"] for r in names}
            if len(crc)!=82 or 0xa173137d not in crc:continue
            hits=sum(observed[h] for h in crc)
            english_candidates.append({"table":fmt(base),"reference":ref,"offset":off,
                "matched_rows":hits,"matched_distinct":len(set(observed)&set(crc)),
                "bromide_index":crc[0xa173137d],"names":names})
    english_candidates.sort(key=lambda r:r["matched_rows"],reverse=True)
    print("REMAKE_SECONDARY_ENGLISH_CANDIDATES",json.dumps(english_candidates[:4]),flush=True)
    assert japanese and len(japanese)==82
    # Execute the original Japanese CRC32B and publication loop with
    # original static strings and a synthetic initialized registry.
    from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM
    from unicorn.arm64_const import UC_ARM64_REG_X23,UC_ARM64_REG_X25,UC_ARM64_REG_X28,UC_ARM64_REG_PC
    emu=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for p in (0x01a6c000,):
        emu.mem_map(p,4096);emu.mem_write(p,raw(p-BASE,4096))
    emu.mem_map(0x0530d000,4096)
    mem=0x70000000;emu.mem_map(mem,0x10000)
    header_ptr=mem+0x1000;ptrs=mem+0x2000;name_ptr=mem+0x3000
    emu.mem_write(header_ptr,struct.pack("<IIQ",0,82,ptrs))
    for rec in japanese:
        i=rec["index"];emu.mem_write(name_ptr,rec["name"].encode()+bytes(1))
        emu.reg_write(UC_ARM64_REG_X23,name_ptr)
        emu.reg_write(UC_ARM64_REG_X25,header_ptr)
        emu.reg_write(UC_ARM64_REG_X28,i)
        emu.emu_start(0x01a6c144,0x01a6c1a8,count=2048)
        assert emu.reg_read(UC_ARM64_REG_PC)==0x01a6c1a8
        assert struct.unpack("<II",bytes(emu.mem_read(0x0530d154+8*i,8)))==(int(rec["crc32"],16),i)
        assert struct.unpack("<Q",bytes(emu.mem_read(ptrs+8*i,8)))[0]==0x0530d154+8*i
    assert struct.unpack("<I",bytes(emu.mem_read(header_ptr,4)))[0]==82
    jp_blob=bytes(emu.mem_read(0x0530d154,82*8))
    a.out.parent.mkdir(parents=True,exist_ok=True)
    (a.out.parent/"secondary-japanese-hash-records.u32le").write_bytes(jp_blob)
    namespace_proof={"japanese_table":fmt(jp_base),"japanese_records":japanese,
        "english_candidates":english_candidates,"helper_window":helper_rows,
        "native_japanese_crc_publication":82,"japanese_record_sha256":sha(jp_blob),
        "native_english_registry_verified":False,"promotion_authorized":False}
    print("REMAKE_SECONDARY_NATIVE_JAPANESE",json.dumps({"records":82,"sha256":sha(jp_blob)}),flush=True)
    # Verify the exact English table referenced by the native helper.
    assert len(english_candidates)==1
    en=english_candidates[0]
    assert en["table"]=="0x04965EF0" and en["offset"]==0x430
    assert en["bromide_index"]==69 and en["matched_rows"]==count
    from unicorn.arm64_const import UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X8,UC_ARM64_REG_X9,UC_ARM64_REG_X13,UC_ARM64_REG_X14,UC_ARM64_REG_X22,UC_ARM64_REG_X29,UC_ARM64_REG_X30,UC_ARM64_REG_SP
    mapped_pages={0x01a6c000}
    def map_code(lo,hi):
        for p in range(lo&~4095,(hi+4095)&~4095,4096):
            if p not in mapped_pages:
                emu.mem_map(p,4096);emu.mem_write(p,raw(p-BASE,4096));mapped_pages.add(p)
    map_code(0x01a86140,0x01a867b0)
    map_code(0x01a6bea0,0x01a6c4ac)
    en_page=0x0530c000
    emu.mem_map(en_page,4096)
    en_header=en_page+0x950
    en_ptrs=mem+0x4000
    en_records=en_page+0xbfc
    emu.mem_write(en_header,struct.pack("<IIQ",0,82,en_ptrs))
    for rec in en["names"]:
        i=rec["index"];emu.mem_write(name_ptr,rec["name"].encode()+bytes(1))
        emu.reg_write(UC_ARM64_REG_X22,name_ptr)
        emu.reg_write(UC_ARM64_REG_X25,en_header)
        emu.reg_write(UC_ARM64_REG_X28,i)
        emu.emu_start(0x01a8629c,0x01a862fc,count=2048)
        assert emu.reg_read(UC_ARM64_REG_PC)==0x01a862fc
        assert struct.unpack("<II",bytes(emu.mem_read(en_records+8*i,8)))==(int(rec["crc32"],16),i)
        assert struct.unpack("<Q",bytes(emu.mem_read(en_ptrs+8*i,8)))[0]==en_records+8*i
    assert struct.unpack("<I",bytes(emu.mem_read(en_header,4)))[0]==82
    en_blob=bytes(emu.mem_read(en_records,82*8))
    emu.reg_write(UC_ARM64_REG_X9,82)
    emu.emu_start(0x01a863bc,0x01a86334,count=1000000)
    assert emu.reg_read(UC_ARM64_REG_PC)==0x01a86334
    en_sorted=[struct.unpack("<II",bytes(emu.mem_read(p,8))) for p in struct.unpack("<82Q",bytes(emu.mem_read(en_ptrs,82*8)))]
    assert en_sorted==sorted(struct.iter_unpack("<II",en_blob))
    for off in (0xbf0,0xbf8,0x94c):emu.mem_write(en_page+off,bytes([1]))
    lookup_sp=mem+0xc000;stop=mem+0xe000
    def lookup(h):
        emu.reg_write(UC_ARM64_REG_X0,h);emu.reg_write(UC_ARM64_REG_X1,0)
        emu.reg_write(UC_ARM64_REG_SP,lookup_sp);emu.reg_write(UC_ARM64_REG_X30,stop)
        emu.emu_start(0x01a86140,stop,count=2048)
        assert emu.reg_read(UC_ARM64_REG_PC)==stop
        assert emu.reg_read(UC_ARM64_REG_SP)==lookup_sp
        return emu.reg_read(UC_ARM64_REG_X0)&0xffffffff
    expected_by_hash=dict(struct.iter_unpack("<II",en_blob))
    assert len(expected_by_hash)==82
    for h,i in expected_by_hash.items():
        emu.mem_write(en_page+0x940,bytes(1))
        assert lookup(h)==i and lookup(h)==i
    misses=[h for h in (0,1,0xffffffff) if h not in expected_by_hash]
    for h in misses:assert lookup(h)==0xffffffff
    print("REMAKE_SECONDARY_ENGLISH_EXECUTION",json.dumps({"publication":82,"sort":82,
        "cold_lookup":82,"warm_lookup":82,"negative":len(misses),"record_sha256":sha(en_blob)}),flush=True)
    # Original field descriptor + native English BL + native row write.
    # The registry/allocator and cache flag are explicitly fixture state.
    bcsv=0x71000000
    emu.mem_map(bcsv,(len(b)+4095)&~4095);emu.mem_write(bcsv,b)
    mapping_page=0x04bc0000;cache_got_page=0x04bbf000
    emu.mem_map(mapping_page,4096);emu.mem_map(cache_got_page,4096)
    descriptor_flag=mem+0x5000;descriptor_cache=mem+0x5100
    mapping=mem+0x6000;array=0x72000000
    emu.mem_map(array,0x10000)
    array+=8
    emu.mem_write(mapping,struct.pack("<IIQ",count,0,array))
    emu.mem_write(mapping_page+0x48,struct.pack("<Q",mapping))
    emu.mem_write(cache_got_page+0xe88,struct.pack("<Q",descriptor_flag))
    emu.mem_write(cache_got_page+0xe90,struct.pack("<Q",descriptor_cache))
    emu.mem_write(descriptor_flag,bytes([1]))
    emu.mem_write(descriptor_cache,bytes([255])*0x1ac)
    emu.mem_write(array-8,bytes([165])*8+bytes(count*2)+bytes([165])*8)
    sp=mem+0xb000;frame=mem+0xa000
    expected=[]
    for i in range(count):
        offset=first+i*stride;row=bcsv+offset
        assert struct.unpack_from("<I",b,offset)[0]==offset
        h=struct.unpack_from("<I",b,offset+48)[0]
        expected.append(expected_by_hash[h])
        emu.reg_write(UC_ARM64_REG_SP,sp)
        emu.reg_write(UC_ARM64_REG_X29,frame)
        emu.reg_write(UC_ARM64_REG_X13,descriptor_flag)
        emu.reg_write(UC_ARM64_REG_X14,row)
        emu.reg_write(UC_ARM64_REG_X8,offset)
        emu.mem_write(sp+8,struct.pack("<Q",row))
        emu.emu_start(0x01a6bea0,0x01a6c4ac,count=4096)
        assert emu.reg_read(UC_ARM64_REG_PC)==0x01a6c4ac,(i,hex(emu.reg_read(UC_ARM64_REG_PC)))
        assert struct.unpack("<H",bytes(emu.mem_read(array+2*i,2)))[0]==expected[-1],i
    out=bytes(emu.mem_read(array,count*2))
    assert out==struct.pack("<"+"H"*count,*expected)
    assert bytes(emu.mem_read(array-8,8))==bytes(emu.mem_read(array+count*2,8))==bytes([165])*8
    assert bytes(emu.mem_read(bcsv,len(b)))==b
    assert struct.unpack("<I",bytes(emu.mem_read(descriptor_cache+0x2c,4)))[0]==48
    assert all(expected[r["index"]]==69 for r in photo_rows)
    linked_proof={"rows":count,"photo_rows":len(photo_rows),"bromide_index":69,
        "native_descriptor_offset":48,"native_english_lookup_called":True,
        "output_sha256":sha(out),"original_bcsv_bytes_unchanged":True,"array_guards_unchanged":True,
        "synthetic_initialized_registry_and_allocation":True,"promotion_authorized":False}
    print("REMAKE_SECONDARY_LINKED_ALL_ROWS",json.dumps(linked_proof),flush=True)
    (a.out.parent/"secondary-english-hash-records.u32le").write_bytes(en_blob)
    (a.out.parent/"secondary-mapping-indices-native-english.u16le").write_bytes(out)
    namespace_proof["native_english_registry_verified"]=True
    namespace_proof["linked_native_mapping"]=linked_proof
    report={"schema":"acnh-secondary-mapping-candidates-v4","got":fmt(got),"target":fmt(target),
        "page_proof":page_proof,"producer_windows":candidates,"field_candidates":matches,
        "source_windows":original_windows,"registry_pointer_candidates":pointer_candidates,"field_histograms":field_histograms,"photo_rows":photo_rows,"namespace_proof":namespace_proof,"source_field_verified":True,"promotion_authorized":False}
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text(json.dumps(report,indent=2)+"\\n")
if __name__=="__main__":main()
