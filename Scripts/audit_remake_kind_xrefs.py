#!/usr/bin/env python3
"""Static xref candidates for the original item-kind row map. No runtime claims."""
import argparse, hashlib, json, struct, importlib.util
from pathlib import Path
from collections import defaultdict
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

EXPECTED="83970061788f10049e2e60d687571b8dc87e5014521889ac4611a7f6b9c6e180"
TARGETS={"kind_got":0x04bc00c8,"kind_count":0x05326ec0,"kind_data":0x05326ec8,
         "kind_manager":0x0532a778,"outfit_got":0x04bc0020,"outfit_count":0x05326ce8,
         "outfit_data":0x05326cf0,"outfit_manager":0x0532a7e8}
# Outfit count address is a candidate from adjacent field layout, not an asserted alias.
CONTROLS={"direct_kind_reader":(0x01ad9fd0,0x01ada0b0),"body_formatter":(0x01b003d0,0x01b00680)}
def main():
    p=argparse.ArgumentParser();p.add_argument("--upstream",type=Path,required=True);p.add_argument("--out",type=Path,required=True);a=p.parse_args()
    spec=importlib.util.spec_from_file_location("r64",a.upstream/"Scripts/acnh303_r64_ui_elf_refs.py")
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    elfpath=a.upstream/mod.ELF;blob=elfpath.read_bytes()
    if hashlib.sha256(blob).hexdigest()!=EXPECTED:raise ValueError("ELF digest mismatch")
    segs=mod.decode_elf(blob)
    def file_bytes(va,size):
        for seg in segs:
            d=va-seg["va"]
            if 0<=d and d+size<=seg["size"]:
                return blob[seg["file_offset"]+d:seg["file_offset"]+d+size]
        return None
    with elfpath.open("rb") as f:
        elf=ELFFile(f)
        offsets={x for x in (0,0x100000) if x>=0}
        reloc=defaultdict(list)
        wanted={v-base for base in offsets for v in TARGETS.values()}
        for section in elf.iter_sections():
            if not isinstance(section,RelocationSection):continue
            for r in section.iter_relocations():
                if r["r_offset"] in wanted:
                    reloc[r["r_offset"]].append({"section":section.name,"type":r["r_info_type"],"symbol_index":r["r_info_sym"],"addend":r.entry.get("r_addend")})
    all_targets=defaultdict(list)
    for base in offsets:
        for name,g in TARGETS.items():all_targets[g-base].append((base,name))
    pages={x&~4095 for x in all_targets}
    records=defaultdict(list)
    for seg in segs:
        if not seg["flags"]&1:continue
        start=seg["file_offset"];va=seg["va"];size=seg["size"]
        # Bounded lexical ADRP search; no full register liveness/control-flow proof.
        for d in range(0,size-4,4):
            w=struct.unpack_from("<I",blob,start+d)[0];pc=va+d
            pg=mod.adrp_page(pc,w)
            if pg not in pages:continue
            rd=w&31
            for step in range(1,9):
                if d+step*4+4>size:break
                q=struct.unpack_from("<I",blob,start+d+step*4)[0]
                # Stop at unconditional control transfer, or same-register ADRP.
                if q&0x7c000000==0x14000000 or q&0xfffffc1f in (0xd61f0000,0xd63f0000,0xd65f0000):break
                if q&0x9f000000==0x90000000 and q&31==rd:break
                if ((q>>5)&31)!=rd:continue
                if q&0xff000000==0x91000000:
                    addr=pg+(((q>>10)&4095)<<(12 if q&(1<<22) else 0));kind="address"
                elif q&0x3b000000==0x39000000 and not q&(1<<26):
                    addr=pg+(((q>>10)&4095)<<(q>>30));kind="load" if q&(1<<22) else "store_candidate"
                else:continue
                for base,name in all_targets.get(addr,[]):
                    records[base,name].append({"adrp_ghidra":hex(pc+base),"use_ghidra":hex(pc+step*4+base),"distance":step,"kind":kind,"words":[hex(w),hex(q)]})
                if kind=="address" and q&31==rd:break
                if kind=="load" and q&31==rd:break
    reports=[]
    for base in sorted(offsets):
        rows={}
        for name,g in TARGETS.items():
            v=g-base;raw=file_bytes(v,8);rr=reloc[v]
            hits=records[base,name]
            rows[name]={"ghidra":hex(g),"elf_va":hex(v),"file_backed_qword":None if raw is None else hex(int.from_bytes(raw,"little")),
                        "relocations":rr,"xrefs":hits}
        controls={k:any(lo<=int(x["use_ghidra"],16)<hi for name in ("kind_count","kind_data","kind_got") for x in rows[name]["xrefs"]) for k,(lo,hi) in CONTROLS.items()}
        reports.append({"ghidra_minus_elf_base":hex(base),"controls":controls,"targets":rows})
    viable=[r for r in reports if all(r["controls"].values())]
    # Relative relocation evidence can establish an alias, not the contents of its runtime array.
    alias=[]
    for r in viable:
        t=r["targets"];expected=int(t["kind_count"]["elf_va"],16)
        got=t["kind_got"]
        if any(x["type"]==1027 and x["addend"]==expected for x in got["relocations"]):
            alias.append({"base":r["ghidra_minus_elf_base"],"kind_got_to_count":"R_AARCH64_RELATIVE","destination":hex(expected)})
    report={"schema":"acnh-kind-map-native-xrefs-v1","elf_sha256":EXPECTED,"address_hypotheses":reports,"viable_base_count":len(viable),"relocation_alias_evidence":alias,
            "native_mapping_recovered":False,"runtime_verified":False,
            "limits":["bounded ADRP plus immediate unsigned load/store/address candidates; no full register liveness","store candidates and address references require function-level review","no proof of array initialization or entry identities"]}
    a.out.parent.mkdir(parents=True,exist_ok=True);a.out.write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({"viable_bases":[r["ghidra_minus_elf_base"] for r in viable],"alias":alias,
        "counts":[{"base":r["ghidra_minus_elf_base"],"controls":r["controls"],"targets":{k:{"refs":len(v["xrefs"]),"store_candidates":sum(x["kind"]=="store_candidate" for x in v["xrefs"])} for k,v in r["targets"].items()}} for r in reports]}))
    if len(viable)!=1:raise SystemExit("Address base not uniquely confirmed; inspect artifact")
if __name__=="__main__":main()
