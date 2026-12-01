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
    refs=[0x01c131c4,0x01c13248,0x01c135b8,0x01c1363c,0x01c136dc]
    # Print concise native evidence to CI log for subsequent independent review.
    print("REMAKE_GETTERS",json.dumps({hex(x):window(x-8,x+24) for x in refs}))
    print("REMAKE_VTABLES",json.dumps(tables))
    print("REMAKE_CALLER_A",json.dumps(windows["caller_a"][:48]))
    print("REMAKE_CALLER_B",json.dumps(windows["caller_b"][:48]))
    a.out.mkdir(parents=True,exist_ok=False)
    report={"schema":"acnh-remake-getter-proof-candidates-v1","elf_sha256":sha(elf),"nso_sha256":sha(nso),"windows":windows,"vtable_slots":tables,"direct_calls":calls,"member_ownership_verified":False,"runtime_verified":False}
    (a.out/"native-getters.json").write_text(json.dumps(report,indent=2)+"\n")
if __name__=="__main__":main()
