#!/usr/bin/env python3
"""Compare bounded original call preparation for the three icon families."""
import argparse, hashlib, importlib.util, json
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from audit_cloth_icon_native_xrefs import EXPECTED

CALLS={"FtrIcon":(0x19f6558,0x19f6578,0x3fc54a5),
       "ClosetIcon":(0x19f6a28,0x19f6a48,0x3fc043b),
       "GardeningIcon":(0x19f754c,0x19f756c,0x3f91f0d)}
TARGET=0x672610
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--upstream",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    spec=importlib.util.spec_from_file_location("r64",a.upstream/"Scripts/acnh303_r64_ui_elf_refs.py")
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    blob=(a.upstream/m.ELF).read_bytes()
    if hashlib.sha256(blob).hexdigest()!=EXPECTED:raise ValueError("ELF identity mismatch")
    seg=m.decode_elf(blob)
    def raw(va,n,ex=True):
        for s in seg:
            if (not ex or s["flags"]&1) and s["va"]<=va and va+n<=s["va"]+s["size"]:
                off=s["file_offset"]+va-s["va"];return blob[off:off+n]
        raise ValueError("unmapped VA "+hex(va))
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    def describe(i):
        r,w=i.regs_access()
        return {"pc":hex(i.address),"asm":i.mnemonic+" "+i.op_str,"raw":i.bytes.hex(),
                "reads":[i.reg_name(x) for x in r],"writes":[i.reg_name(x) for x in w]}
    records=[]
    for name,(start,call,va) in CALLS.items():
        b=raw(start,call-start+4)
        ins=list(cs.disasm(b,start))
        if len(ins)*4!=len(b) or ins[-1].mnemonic!="bl" or int(ins[-1].op_str.lstrip("#"),16)!=TARGET:raise ValueError("call changed")
        if raw(va,len(name)+1,False)!=name.encode()+b"\0":raise ValueError("literal changed")
        if ins[0].mnemonic!="adrp" or ins[1].mnemonic!="add":raise ValueError("pair changed")
        a0=ins[0].op_str.split(", ");a1=ins[1].op_str.split(", ")
        if a0[0]!="x9" or a1[:2]!=["x9","x9"] or int(a0[1].lstrip("#"),16)+int(a1[2].lstrip("#"),0)!=va:raise ValueError("literal computation changed")
        middle=[describe(i) for i in ins[2:-1]]
        stores=[i for i in middle if i["asm"]=="stp x8, x9, [sp]"]
        moves=[i for i in middle if i["asm"]=="mov x1, sp"]
        # Only certify the simple straight-line pattern: no other memory
        # stores, branches, stack pointer change, or argument overwrite.
        clean=bool(len(stores)==len(moves)==1)
        if clean:
            store=int(stores[0]["pc"],16);move=int(moves[0]["pc"],16)
            for i in middle:
                pc=int(i["pc"],16);mn=i["asm"].split()[0];writes=set(i["writes"])
                if mn.startswith(("b","cb","tb","ret")) or "sp" in writes or (pc<store and writes&{"x9","w9"}) or (pc>move and writes&{"x1","w1"}):clean=False
                if mn.startswith("st") and pc!=store:clean=False
        records.append({"family":name,"literal_va":hex(va),"call":hex(call),"target":hex(TARGET),
            "window_sha256":hashlib.sha256(b).hexdigest(),"instructions":[describe(i) for i in ins],
            "bounded_stack_argument_pattern_verified":clean,
            "argument_pattern":"X9 -> [SP+8]; X1=SP -> BL" if clean else None,
            "callee_loader_verified":False,"runtime_verified":False})
    callee=raw(TARGET,0x100)
    result={"schema":"acnh-cloth-icon-argument-flow-v1","elf_sha256":EXPECTED,
        "verified_bounded_patterns":sum(r["bounded_stack_argument_pattern_verified"] for r in records),
        "records":records,"callee_window_sha256":hashlib.sha256(callee).hexdigest(),
        "callee_head":[describe(i) for i in cs.disasm(callee,TARGET)],
        "runtime_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k!="callee_head"}))
if __name__=="__main__":main()
