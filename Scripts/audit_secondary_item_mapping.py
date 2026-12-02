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

    report={"schema":"acnh-secondary-mapping-candidates-v2","got":fmt(got),"target":fmt(target),
        "page_proof":page_proof,"producer_windows":candidates,"field_candidates":matches,
        "source_windows":original_windows,"registry_pointer_candidates":pointer_candidates,"field_histograms":field_histograms,"photo_rows":photo_rows,"source_field_verified":False,"promotion_authorized":False}
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text(json.dumps(report,indent=2)+"\\n")
if __name__=="__main__":main()
