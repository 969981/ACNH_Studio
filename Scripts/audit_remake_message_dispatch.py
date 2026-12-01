#!/usr/bin/env python3
"""Trace original remake message members and virtual lookup candidates; no inferred fallback."""
import argparse,hashlib,json,struct,sys
from collections import defaultdict
from pathlib import Path
BASE=0x100000
ELF_SHA="145903c25d37a7c90e8818440bcf462b3dca490e11e45cf435605ab00d709664"
NSO_SHA="68c7fbeda353f8e4a283eac6a9b99e713e72a327048214bf6a4e7214616b87c1"
TOKENS=("STR_Remake_BodyColor","STR_Remake_FabricColor","STR_Remake_BodyColorCommon","STR_Remake_FabricColorCommon","STR_Remake_PartsCommon","STR_Remake_BodyParts","STR_Remake_FabricParts","STR_Remake_CmnFabricCategory","%s_%05d_%d")
def main():
    p=argparse.ArgumentParser();p.add_argument("--upstream",type=Path,required=True);p.add_argument("--out",type=Path,required=True);a=p.parse_args()
    sys.path.insert(0,str(a.upstream/"Scripts"))
    from acnh303_r100_nso_decode import decode
    from acnh303_round11_elf_xref import parse_elf,get_bytes_va,adr_target,adrp_target,add_imm
    from acnh303_item_resource_v12 import table,field,text
    from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
    elf,nso,mapped,segments,raw,tags,rel=decode(a.upstream)
    sha=lambda b:hashlib.sha256(b).hexdigest()
    assert sha(elf)==ELF_SHA and sha(nso)==NSO_SHA
    es=parse_elf(elf);base=min(s["vaddr"] for s in es)&~0xfff
    start,code=mapped[0];end=start+len(code);ex=[s for s in es if s["flags"]&1]
    for i in range(0,len(code),4096):
        b=code[i:i+4096];assert get_bytes_va(elf,ex,base+start+i,len(b))==b
    def g(va):return f"0x{va+BASE:08X}"
    def ptr(va):
        r=rel.get(va,{})
        return r.get("addend") if r.get("symbol")==0 and r.get("type") in ("RELR",1027) else None
    md=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def window(va,size):
        if not start<=va<end:return []
        b=code[va-start:min(va-start+size,len(code))]
        return [{"va":g(i.address),"bytes":bytes(i.bytes).hex(),"instruction":i.mnemonic+" "+i.op_str} for i in md.disasm(b,va)]
    literals=defaultdict(set)
    for token in TOKENS:
        needle=token.encode("ascii")+b"\0"
        for va,b in mapped[1:]:
            off=0
            while True:
                x=b.find(needle,off)
                if x<0:break
                literals[token].add(va+x);off=x+1
    address_tokens=defaultdict(set);pointer_tokens=defaultdict(set)
    for token,positions in literals.items():
        for va in positions:address_tokens[va].add(token)
    for slot in rel:
        target=ptr(slot)
        if target in address_tokens:pointer_tokens[slot].update(address_tokens[target])
    target_pages={x&~4095 for x in set(address_tokens)|set(pointer_tokens)}
    refs=defaultdict(list);branches=defaultdict(list)
    wanted={x-BASE for x in (0x01c13270,0x01ae1ef0,0x01b003d0,0x01b000c0)}
    def record(va,target,kind):
        for token in (address_tokens if kind=="direct" else pointer_tokens).get(target,[]):
            refs[token].append({"code":g(va),"target":g(target),"kind":kind})
    for j,(w,) in enumerate(struct.iter_unpack("<I",code)):
        pc=start+j*4
        if w&0x7c000000==0x14000000:
            disp=w&0x3ffffff;disp=disp-(1<<26) if disp&(1<<25) else disp;target=pc+disp*4
            if target in wanted:branches[target].append(g(pc))
        adr=adr_target(w,pc)
        if adr in address_tokens:record(pc,adr,"direct")
        if adr in pointer_tokens:record(pc,adr,"relocated_pointer")
        page=adrp_target(w,pc)
        if page not in target_pages:continue
        rd=w&31
        for step in range(1,9):
            offset=(j+step)*4
            if offset+4>len(code):break
            q=struct.unpack_from("<I",code,offset)[0]
            if q&0x7c000000==0x14000000 or q&0xfffffc1f in (0xd61f0000,0xd63f0000,0xd65f0000):break
            if q&0x9f000000==0x90000000 and q&31==rd:break
            if (q>>5)&31!=rd:continue
            add=add_imm(q)
            if add:
                target=page+add["imm"]
                if target in address_tokens:record(pc,target,"direct")
                if target in pointer_tokens:record(pc,target,"relocated_pointer")
                if q&31==rd:break
            elif q&0xffc00000==0xf9400000:
                target=page+((q>>10)&4095)*8
                if target in pointer_tokens:record(pc,target,"relocated_pointer")
                if q&31==rd:break
    assert any(0x03098930<=int(r["code"],16)<0x03099000 or 0x02c69630<=int(r["code"],16)<0x02c69d00 for r in refs["STR_Remake_BodyColor"]),refs["STR_Remake_BodyColor"]
    method=0x01c13270-BASE
    slots=[s for s in rel if ptr(s)==method]
    tables=[]
    for slot in sorted(slots):
        rows=[]
        for delta in range(-48,65,8):
            addr=slot+delta;target=ptr(addr)
            rows.append({"slot":g(addr),"relative_offset":delta,"target":None if target is None else g(target),"text_window":window(target,64) if target is not None else []})
        tables.append({"method_slot":g(slot),"nearby_relocations":rows,"member_getter_proven":False})
    _,kc,ks,_=table(a.upstream,"ItemKind");_,ic,items,_=table(a.upstream,"ItemParam")
    assert len(ks)==189 and len(items)==11178
    kind=text(field(ks[0x74],kc,"87BF00E8"));assert kind=="Bromide"
    item_map={int.from_bytes(field(b,ic,"54706054"),"little"):b for b in items}
    assert 0x191a in item_map
    expected_crc=__import__("zlib").crc32(kind.encode())
    target_crc=int.from_bytes(field(item_map[0x191a],ic,"5270EB75"),"little")
    photo_items=[k for k,b in item_map.items() if int.from_bytes(field(b,ic,"5270EB75"),"little")==expected_crc]
    sources={}
    # Probe the exact representative ID key across all eight original message members.
    from audit_item_remake_names import get,parse_sarc,parse_msbt,decompress,visible_msbt,LOCALES
    matches=[];members={f"Remake/{t}.msbt" for t in TOKENS if t.startswith("STR_")}
    for loc in LOCALES:
        path=f"Message/String_{loc}.sarc.zs";b=get(path);sources[path]=sha(b)
        plain,_=decompress(b,limit=64*1024*1024);_,entries=parse_sarc(plain)
        for member,b in entries:
            if member not in members:continue
            digest=sha(b)
            for e in parse_msbt(b)["entries"]:
                key=e["label"]
                if key and key.startswith(f"{kind}_{0x191a:05d}_"):
                    txt,_,err=visible_msbt(e["text"])
                    matches.append({"locale":loc,"member":member,"label":key,"text_index":e["index"],"text":txt,"malformed_controls":err,"msbt_sha256":digest})
    rows={t:{"literal_addresses":[g(v) for v in sorted(literals[t])],"relocated_slots":[g(s) for s,ts in pointer_tokens.items() if t in ts],"lexical_refs":refs[t]} for t in TOKENS}
    report={"schema":"acnh-native-remake-message-dispatch-v1","source_commit":"44ce9d269638f953429b37086195893724b9100c","elf_sha256":ELF_SHA,"nso_sha256":NSO_SHA,"message_archives":sources,"literal_references":rows,"direct_branch_candidates":{g(t):branches[t] for t in sorted(wanted)},"virtual_method_tables":tables,"photo_representative":{"native_kind_index":116,"native_kind":kind,"representative_item_id":0x191a,"representative_item_raw_kind_crc":target_crc,"same_kind":target_crc==expected_crc,"kind_item_count":len(photo_items),"exact_original_key_records":matches},"native_method_window":window(method,0x260),"native_member_getter_verified":False,"fabric_formatter_verified":False,"shared_fallback_verified":False,"runtime_verified":False,"limits":"Literal/relocation/lexical branch candidates require function and call dataflow review. Representative key record is evidence for a separate virtual lookup path, not global body/fabric name promotion."}
    a.out.mkdir(parents=True,exist_ok=False)
    (a.out/"message-dispatch.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf8")
    print(json.dumps({"literal_counts":{t:{"literals":len(r["literal_addresses"]),"slots":len(r["relocated_slots"]),"refs":len(r["lexical_refs"])} for t,r in rows.items()},"virtual_slots":[g(s) for s in slots],"photo_kind_count":len(photo_items),"representative_same_kind":target_crc==expected_crc,"photo_key_members":dict(__import__("collections").Counter(r["member"] for r in matches)),"runtime_verified":False}))
if __name__=="__main__":main()
