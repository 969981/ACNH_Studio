#!/usr/bin/env python3
"""Recover bounded original ADRP-based references to the three family objects."""
import argparse,hashlib,importlib.util,json,struct
from collections import Counter
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import ARM64_OP_REG,ARM64_OP_IMM,ARM64_OP_MEM
from audit_cloth_icon_native_xrefs import EXPECTED

OBJECTS={"FtrIcon":0x522aa28,"ClosetIcon":0x522ab20,"GardeningIcon":0x522ac00}
INIT={"FtrIcon":0x19f6564,"ClosetIcon":0x19f6a34,"GardeningIcon":0x19f7558}
def main():
    p=argparse.ArgumentParser();p.add_argument("--upstream",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    spec=importlib.util.spec_from_file_location("r64",a.upstream/"Scripts/acnh303_r64_ui_elf_refs.py")
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    blob=(a.upstream/mod.ELF).read_bytes()
    if hashlib.sha256(blob).hexdigest()!=EXPECTED:raise ValueError("ELF identity")
    segs=mod.decode_elf(blob);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    page_set={v&~0xfff for v in OBJECTS.values()};records=[];seen=set()
    def describe(i):
        return {"pc":hex(i.address),"asm":i.mnemonic+" "+i.op_str,"raw":i.bytes.hex()}
    for s in segs:
        if not s["flags"]&1:continue
        off=s["file_offset"];size=s["size"]&~3;va=s["va"]
        for idx,(word,) in enumerate(struct.iter_unpack("<I",memoryview(blob)[off:off+size])):
            pc=va+idx*4;page=mod.adrp_page(pc,word)
            if page not in page_set:continue
            window=blob[off+idx*4:min(off+size,off+idx*4+36)]
            ins=list(cs.disasm(window,pc))
            if not ins or ins[0].mnemonic!="adrp":continue
            reg=ins[0].operands[0].reg;regname=cs.reg_name(reg)
            for i in ins[1:]:
                if i.mnemonic.startswith(("b","cb","tb","ret")):break
                target=None;mode=None
                ops=i.operands
                if i.mnemonic=="add" and len(ops)==3 and ops[1].type==ARM64_OP_REG and ops[1].reg==reg and ops[2].type==ARM64_OP_IMM:
                    target=page+(ops[2].imm<<ops[2].shift.value);mode="address_materialization"
                elif i.mnemonic.startswith(("ld","st")):
                    for op in ops:
                        if op.type==ARM64_OP_MEM and op.mem.base==reg and not op.mem.index:
                            target=page+op.mem.disp;mode="direct_memory_operand";break
                if target is not None:
                    for family,base in OBJECTS.items():
                        if not base<=target<base+0x34:continue
                        key=(family,pc,i.address,target)
                        if key in seen:continue
                        seen.add(key)
                        # Bounded straight-line candidate, not a function identity or verified consumer.
                        context=list(cs.disasm(blob[max(off,off+(i.address-va)-16):min(off+size,off+(i.address-va)+36)],max(va,i.address-16)))
                        records.append({"family":family,"object_va":hex(base),"target_va":hex(target),"field_offset":target-base,
                            "adrp_pc":hex(pc),"use_pc":hex(i.address),"mode":mode,"distance_instructions":(i.address-pc)//4,
                            "initializer_reference":pc==INIT[family],"instruction_pair":[describe(ins[0]),describe(i)],
                            "context":[describe(j) for j in context],"native_loader_verified":False})
                _,writes=i.regs_access()
                aliases={regname,"w"+regname[1:]} if regname.startswith("x") else {regname}
                if aliases&{cs.reg_name(r) for r in writes}:break
    for f,p in INIT.items():
        if not any(r["family"]==f and r["adrp_pc"]==hex(p) and r["field_offset"]==0 for r in records):
            raise ValueError("missing known initializer reference "+f)
    summary={}
    for family in OBJECTS:
        rs=[r for r in records if r["family"]==family]
        summary[family]={"references":len(rs),"initializer":sum(r["initializer_reference"] for r in rs),
            "other_candidates":sum(not r["initializer_reference"] for r in rs),
            "field_offsets":dict(Counter(hex(r["field_offset"]) for r in rs)),
            "example_pcs":[r["use_pc"] for r in rs if not r["initializer_reference"]][:15]}
    result={"schema":"acnh-icon-global-consumers-v1","elf_sha256":EXPECTED,"summary":summary,
        "scope":"bounded ADRP plus ADD or direct memory operand, up to eight subsequent instructions; not complete control flow or runtime consumption",
        "runtime_verified":False,"records":records}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k!="records"},ensure_ascii=True))
if __name__=="__main__":main()
