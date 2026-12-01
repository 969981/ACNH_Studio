#!/usr/bin/env python3
"""Recover original code windows and bounded call-site candidates for both clothing icon families."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from audit_cloth_icon_native_xrefs import EXPECTED

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--upstream",type=Path,required=True)
    p.add_argument("--xrefs",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    spec=importlib.util.spec_from_file_location("r64",a.upstream/"Scripts/acnh303_r64_ui_elf_refs.py")
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    blob=(a.upstream/mod.ELF).read_bytes()
    if hashlib.sha256(blob).hexdigest()!=EXPECTED:raise ValueError("ELF identity")
    segments=mod.decode_elf(blob)
    xrefs=json.loads(a.xrefs.read_text("utf-8"))
    if xrefs["elf_sha256"]!=EXPECTED:raise ValueError("xref identity")
    def raw(va,size,exec_only=True):
        for s in segments:
            if (not exec_only or s["flags"]&1) and s["va"]<=va and va+size<=s["va"]+s["size"]:
                off=s["file_offset"]+va-s["va"]
                return blob[off:off+size]
        raise ValueError("unmapped VA "+hex(va))
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    cs.detail=True
    out=[]
    for family in ("FtrIcon","ClosetIcon"):
        refs={x["code_va"]:x for r in xrefs["records"] if r["token"]==family for x in r["references"]}
        if len(refs)!=1:raise ValueError("unexpected reference scope "+family)
        for ref in refs.values():
            pc=int(ref["code_va"],16);literal=int(ref["literal_va"],16)
            pair=raw(pc,8)
            expected=" ".join(f"{int.from_bytes(pair[i:i+4],'little'):08x}" for i in (0,4))
            if expected!=ref["raw_aarch64_instruction_hex"]:raise ValueError("machine code mismatch")
            if raw(literal,len(family)+1,False)!=family.encode()+b"\0":raise ValueError("literal bytes mismatch")
            start=pc-0x80;window=raw(start,0x180)
            instructions=[]
            for i in cs.disasm(window,start):
                reads,writes=i.regs_access()
                instructions.append({"pc":hex(i.address),"mnemonic":i.mnemonic,"operands":i.op_str,
                   "raw":i.bytes.hex(),"reads":[i.reg_name(x) for x in reads],"writes":[i.reg_name(x) for x in writes]})
            calls=[i for i in instructions if pc+8<=int(i["pc"],16)<=pc+0x100 and i["mnemonic"] in ("bl","blr")]
            pair_ops=list(cs.disasm(pair,pc))
            if len(pair_ops)!=2:raise ValueError("invalid instruction pair")
            register=pair_ops[1].op_str.split(",")[0].strip()
            out.append({"family":family,"code_reference":hex(pc),"literal_va":hex(literal),
                "instruction_pattern":ref["instruction_pattern"],"pair_hex":expected,
                "second_destination":register,"window_start":hex(start),"window_sha256":hashlib.sha256(window).hexdigest(),
                "instructions":instructions,"subsequent_call_candidates":calls,
                "verified_argument_flow":False,"native_loader_verified":False,"runtime_verified":False})
    result={"schema":"acnh-cloth-icon-call-windows-v1","elf_sha256":EXPECTED,
        "entries":out,"runtime_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(result,indent=2,ensure_ascii=False)+"\n","utf-8")
    print(json.dumps({**result,"entries":[{k:v for k,v in e.items() if k!="instructions"} for e in out]},ensure_ascii=True))
if __name__=="__main__":main()
