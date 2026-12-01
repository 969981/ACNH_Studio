#!/usr/bin/env python3
"""Compare bounded original call preparation for the three icon families."""
import argparse, hashlib, importlib.util, json, re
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
        # Normalize stack temporary locations to the pointer passed in X1.
        def stack_store(i):
            match=re.fullmatch(r"stp x8, x9, \[sp(?:, #(0x[0-9a-f]+|[0-9]+))?\]",i["asm"])
            return int(match.group(1),0) if match and match.group(1) else 0 if match else None
        def arg_pointer(i):
            if i["asm"]=="mov x1, sp":return 0
            match=re.fullmatch(r"add x1, sp, #(0x[0-9a-f]+|[0-9]+)",i["asm"])
            return int(match.group(1),0) if match else None
        stores=[(i,stack_store(i)) for i in middle if stack_store(i) is not None]
        moves=[(i,arg_pointer(i)) for i in middle if arg_pointer(i) is not None]
        clean=bool(len(stores)==len(moves)==1 and stores[0][1]==moves[0][1])
        stack_offset=stores[0][1] if clean else None
        if clean:
            store=int(stores[0][0]["pc"],16);move=int(moves[0][0]["pc"],16)
            for i in middle:
                pc=int(i["pc"],16);mn=i["asm"].split()[0];writes=set(i["writes"])
                if mn.startswith(("b","cb","tb","ret")) or "sp" in writes or (pc<store and writes&{"x9","w9"}) or (pc>move and writes&{"x1","w1"}):clean=False
                if mn.startswith("st") and pc!=store:clean=False
        # Also prove the X0 original object address, independent of symbol naming.
        x0_addr=None
        for i,j in zip(ins[2:-1],ins[3:-1]):
            if i.mnemonic=="adrp" and j.mnemonic=="add":
                x=i.op_str.split(", ");y=j.op_str.split(", ")
                if x[0]=="x0" and y[:2]==["x0","x0"]:
                    x0_addr=int(x[1].lstrip("#"),16)+int(y[2].lstrip("#"),0)
        expected_x0={"FtrIcon":0x522aa28,"ClosetIcon":0x522ab20,"GardeningIcon":0x522ac00}
        if not clean or x0_addr!=expected_x0[name] or stack_offset!={"FtrIcon":16,"ClosetIcon":0,"GardeningIcon":0}[name]:
            raise ValueError("relative argument proof failed: "+name)
        records.append({"family":name,"literal_va":hex(va),"call":hex(call),"target":hex(TARGET),
            "window_sha256":hashlib.sha256(b).hexdigest(),"instructions":[describe(i) for i in ins],
            "bounded_stack_argument_pattern_verified":clean,
            "argument_pattern":"X8 -> [X1]; X9 -> [X1+8]; BL",
            "stack_offset":stack_offset,"x0_object_va":hex(x0_addr),
            "callee_loader_verified":False,"runtime_verified":False})
    if sum(r["bounded_stack_argument_pattern_verified"] for r in records)!=3:raise ValueError("all three normalized patterns required")
    callee=raw(TARGET,0x100)
    result={"schema":"acnh-cloth-icon-argument-flow-v2","elf_sha256":EXPECTED,
        "verified_bounded_patterns":sum(r["bounded_stack_argument_pattern_verified"] for r in records),
        "records":records,"callee_window_sha256":hashlib.sha256(callee).hexdigest(),
        "callee_head":[describe(i) for i in cs.disasm(callee,TARGET)],
        "runtime_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+"\n","utf-8")
    print(json.dumps(result,ensure_ascii=True))
if __name__=="__main__":main()
