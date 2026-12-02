#!/usr/bin/env python3
"""Independent ItemKind mapping producer reference audit; candidate evidence only.

Run with the same pinned upstream checkout as audit_remake_getter_windows.py.
This tool is deliberately not wired to automatic CI while that queue is blocked.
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
    report={"schema":"acnh-itemkind-mapping-producer-candidates-v1","elf_sha256":ELF_SHA,
        "nso_sha256":NSO_SHA,"reader_anchor":fmt(anchor),"got":fmt(got),
        "relocation":relocation,"relocated_target":fmt(target) if isinstance(target,int) else None,
        "relocation_aliases":aliases,"adjacent_references":refs,
        "producer_verified":False,"runtime_mapping_verified":False,"promotion_authorized":False}
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text(json.dumps(report,indent=2)+"\n",encoding="utf8")
    print(json.dumps({"got":report["got"],"target":report["relocated_target"],
        "references":len(refs),"aliases":len(aliases),"producer_verified":False}))

if __name__=="__main__":
    main()
