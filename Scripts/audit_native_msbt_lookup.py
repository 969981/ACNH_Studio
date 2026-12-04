#!/usr/bin/env python3
"""Execute original resource-name and MSBT label lookup against immutable archive sections."""
import argparse,hashlib,json,struct,sys,zlib
from pathlib import Path
BASE=0x100000
DOMAINS=("BodyParts","FabricParts","BodyColor","FabricColor","CmnFabricCategory")
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--upstream",type=Path,required=True)
    p.add_argument("--dispatch",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    sys.path.insert(0,str(a.upstream/"Scripts"))
    from acnh303_r100_nso_decode import decode
    from audit_item_remake_names import get,parse_sarc,parse_msbt,decompress,visible_msbt,LOCALES
    from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM
    from unicorn.arm64_const import UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X8,UC_ARM64_REG_X19,UC_ARM64_REG_X29,UC_ARM64_REG_X30,UC_ARM64_REG_SP,UC_ARM64_REG_PC
    elf,nso,mapped,segments,raw,tags,rel=decode(a.upstream)
    sha=lambda b:hashlib.sha256(b).hexdigest()
    dispatch=json.loads((a.dispatch/"message-dispatch.json").read_text())
    assert sha(elf)==dispatch["elf_sha256"]=="145903c25d37a7c90e8818440bcf462b3dca490e11e45cf435605ab00d709664"
    assert sha(nso)==dispatch["nso_sha256"]=="68c7fbeda353f8e4a283eac6a9b99e713e72a327048214bf6a4e7214616b87c1"
    pinned={(r["locale"],r["member"],r["label"]):r for r in dispatch["photo_representative"]["exact_original_key_records"]}
    assert len(pinned)==112
    emu=Uc(UC_ARCH_ARM64,UC_MODE_ARM);pages=set()
    def original(addr,size):
        for page in range(addr&~4095,(addr+size+4095)&~4095,4096):
            if page not in pages:
                emu.mem_map(page,4096);emu.mem_write(page,raw(page-BASE,4096));pages.add(page)
    def relative(addr):
        r=rel[addr-BASE];assert r["symbol"]==0 and r["type"] in ("RELR",1027)
        return BASE+r["addend"]
    def put(addr,fmt,*vals):emu.mem_write(addr,struct.pack(fmt,*vals))
    def ptr(addr,value):put(addr,"<Q",value)
    def u32(addr,value):put(addr,"<I",value)
    def read(addr,fmt):return struct.unpack(fmt,bytes(emu.mem_read(addr,struct.calcsize(fmt))))
    resource_entry=0x03d54360;label_entry=0x03b0d9a0
    original(resource_entry,0x1cc);original(label_entry,0x1e0)
    length_table=0x041e0148;original(length_table,12)
    adjustment=struct.unpack("<iii",raw(length_table-BASE,12))
    # Actual relocated virtual method used by the resource lookup.
    vptr=0x048f9770;slot=vptr+0x18;target=relative(slot)
    assert target==0x006bd3a4 and raw(target-BASE,4)==bytes.fromhex("c0035fd6")
    original(slot,8);ptr(slot,target);original(target,4)
    got=0x04bb2d88;original(got,8);ptr(got,relative(got))
    mem=0x70000000;size=0x2000000
    emu.mem_map(mem,size)
    stop=mem+0x1000;sp=mem+0x9000;owner=mem+0xa000;array=mem+0xb000
    records=mem+0xc000;ptrs=mem+0xd000;query=mem+0xe000;keybuf=mem+0xe100;result=mem+0xe200
    def run(entry,x0,x1,output=0):
        for reg,val in ((UC_ARM64_REG_X0,x0),(UC_ARM64_REG_X1,x1),(UC_ARM64_REG_X8,output),(UC_ARM64_REG_SP,sp),(UC_ARM64_REG_X30,stop),(UC_ARM64_REG_X19,0x19191919),(UC_ARM64_REG_X29,0x29292929)):
            emu.reg_write(reg,val)
        emu.emu_start(entry,stop,count=20000)
        assert emu.reg_read(UC_ARM64_REG_PC)==stop
        assert emu.reg_read(UC_ARM64_REG_SP)==sp
        assert emu.reg_read(UC_ARM64_REG_X19)==0x19191919
        assert emu.reg_read(UC_ARM64_REG_X29)==0x29292929
        return emu.reg_read(UC_ARM64_REG_X0)
    def split_sections(b):
        assert b[:8]==b"MsgStdBn" and b[8:10]==bytes.fromhex("fffe")
        n=struct.unpack_from("<H",b,14)[0];at=32;out=[]
        for _ in range(n):
            tag=b[at:at+4].decode("ascii");length=struct.unpack_from("<I",b,at+4)[0]
            body=b[at+16:at+16+length];assert len(body)==length
            out.append((tag,body));at=(at+16+length+15)&~15
        return out
    # Execute the original UTF-16 output helper with the actual relocated
    # wrapper vtable. The imported memcpy is an explicitly labelled host
    # compatibility implementation; no native lookup result is fabricated.
    from unicorn import UC_HOOK_CODE
    from unicorn.arm64_const import UC_ARM64_REG_X2
    output_entry=0x03d4ce90;memcpy_plt=0x04004470
    original(output_entry,0x220);original(memcpy_plt,16)
    output_got=0x04bb4ca0
    output_vptr=relative(output_got)+16
    output_slot=output_vptr+0x18;output_target=relative(output_slot)
    original(output_slot,8);ptr(output_slot,output_target)
    assert output_target==0x038d125c
    original(output_target,0x14)
    out_obj=mem+0xe300;out_buf=mem+0xf008
    host_copies=[0]
    def host_memcpy(uc,addr,size,user):
        dest,src,count=(uc.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2))
        assert 0<=count<=0x10000
        data=bytes(uc.mem_read(src,count))
        uc.mem_write(dest,data)
        uc.reg_write(UC_ARM64_REG_X0,dest)
        uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
        host_copies[0]+=1
    emu.hook_add(UC_HOOK_CODE,host_memcpy,begin=memcpy_plt,end=memcpy_plt)
    output_checks=[]
    def check_output(text_ptr,length,capacity):
        assert 1<=capacity<=1024
        # Guard both sides of the UTF-16 buffer and start with an empty
        # destination as the original lookup wrapper does.
        emu.mem_write(out_buf-8,bytes([165])*8+bytes(capacity*2)+bytes([165])*8)
        emu.mem_write(out_obj,bytes(0x20))
        ptr(out_obj,output_vptr);ptr(out_obj+8,out_buf);u32(out_obj+0x10,capacity)
        ret=run(output_entry,out_obj,result)
        actual_count=read(out_obj+0x18,"<I")[0]
        assert ret==int(bool(text_ptr))
        assert bytes(emu.mem_read(out_buf-8,8))==bytes([165])*8
        assert bytes(emu.mem_read(out_buf+capacity*2,8))==bytes([165])*8
        if text_ptr:
            assert actual_count<capacity
            assert bytes(emu.mem_read(out_buf+actual_count*2,2))==bytes(2)
            actual=bytes(emu.mem_read(out_buf,actual_count*2))
            source=bytes(emu.mem_read(text_ptr,length*2))
            assert actual==source[:actual_count*2]
            if length<capacity:
                assert actual_count==length,(length,capacity,actual_count)
        else:
            assert actual_count==0 and bytes(emu.mem_read(out_buf,2))==bytes(2)
            actual=b""
        return actual_count,sha(actual)
    print("REMAKE_NATIVE_OUTPUT_LAYOUT",json.dumps({"vptr":hex(output_vptr),"slot":hex(output_slot),
        "target":hex(output_target),"memcpy_compatibility":True}),flush=True)
    # Link the real message core, resource search, label search and output
    # helper in a single emulation invocation with original archive bytes.
    core_entry=0x03d4cd40;formatter_entry=0x038d1270;format_plt=0x04004ee0
    original(core_entry,0x14c);original(formatter_entry,0xc0);original(format_plt,16)
    member_fmt=0x04081b02;original(member_fmt,8)
    assert raw(member_fmt-BASE,8)==b"%s.msbt"+bytes(1)
    manager_got=0x04bb2718;core_buffer_got=0x04bb21f8
    original(manager_got,8);original(core_buffer_got,8)
    manager_global=relative(manager_got)
    assert manager_global==0x05af83f0
    core_vptr=relative(core_buffer_got)+16
    assert core_vptr==0x048f9a70
    ptr(core_buffer_got,core_vptr-16)
    core_slot=core_vptr+0x18;core_method=relative(core_slot)
    original(core_slot,8);ptr(core_slot,core_method)
    original(core_method,0x14)
    # Original global indirection points to a synthetic manager containing
    # a single list node. The node is the already validated resource owner.
    manager_cell=mem+0x2100;manager=mem+0x3000;member408=mem+0x4000
    container=mem+0x5000
    ptr(manager_got,manager_cell);ptr(manager_cell,manager)
    ptr(manager+0x408,member408);ptr(member408+8,container)
    ptr(container+0x10,owner+0x20);u32(container+0x1c,0x20)
    ptr(owner+0x28,container+8)
    member_wrapper=mem+0xe400;label_wrapper=mem+0xe500
    member_buf=mem+0xe600;label_buf=mem+0xe700
    ptr(member_wrapper,vptr);ptr(member_wrapper+8,member_buf)
    ptr(label_wrapper,vptr);ptr(label_wrapper+8,label_buf)
    core_formats=[0];trace_counts={name:0 for name in ("core","resource","label","output")}
    def host_member_format(uc,addr,size,user):
        from unicorn.arm64_const import UC_ARM64_REG_X3
        dest,cap,fmt,ap=[uc.reg_read(r) for r in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3)]
        assert cap==256 and fmt==member_fmt
        _,gr,_,go,vo=struct.unpack("<QQQii",bytes(uc.mem_read(ap,32)))
        assert go==-48 and vo==-128
        p=struct.unpack("<Q",bytes(uc.mem_read(gr+go,8)))[0]
        assert p==member_buf
        name=bytes(uc.mem_read(p,128)).split(bytes(1),1)[0]
        data=name+b".msbt"
        assert len(data)<cap
        uc.mem_write(dest,data+bytes(1))
        uc.reg_write(UC_ARM64_REG_X0,len(data))
        uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
        core_formats[0]+=1
    emu.hook_add(UC_HOOK_CODE,host_member_format,begin=format_plt,end=format_plt)
    trace_sites={core_entry:"core",resource_entry:"resource",label_entry:"label",output_entry:"output"}
    def trace_call(uc,addr,size,user):trace_counts[trace_sites[addr]]+=1
    for addr in trace_sites:emu.hook_add(UC_HOOK_CODE,trace_call,begin=addr,end=addr)
    linked_core_cases=[]
    def check_linked_core(loc,member,label,expected):
        name=member.split("/")[-1].removesuffix(".msbt")
        emu.mem_write(member_buf,name.encode()+bytes(1))
        emu.mem_write(label_buf,label.encode()+bytes(1))
        cap=1024
        emu.mem_write(out_buf-8,bytes([165])*8+bytes(cap*2)+bytes([165])*8)
        emu.mem_write(out_obj,bytes(0x20))
        ptr(out_obj,output_vptr);ptr(out_obj+8,out_buf);u32(out_obj+0x10,cap)
        before=trace_counts.copy();fmt_before=core_formats[0]
        emu.reg_write(UC_ARM64_REG_X2,label_wrapper)
        ret=run(core_entry,out_obj,member_wrapper)
        delta={k:trace_counts[k]-before[k] for k in before}
        assert delta=={"core":1,"resource":1,"label":int(not member.endswith("MissingControl.msbt")),"output":1},(loc,member,label,delta)
        assert core_formats[0]-fmt_before==1
        n=read(out_obj+0x18,"<I")[0]
        assert n<cap and ret==int(expected is not None)
        assert bytes(emu.mem_read(out_buf-8,8))==bytes([165])*8
        assert bytes(emu.mem_read(out_buf+cap*2,8))==bytes([165])*8
        data=bytes(emu.mem_read(out_buf,n*2))
        assert bytes(emu.mem_read(out_buf+n*2,2))==bytes(2)
        if expected is None:
            assert n==0 and not data
        else:
            visible,_,err=visible_msbt(data.decode("utf-16-le"))
            assert not err and visible==expected,(loc,member,label,visible,expected)
        linked_core_cases.append({"locale":loc,"member":member,"label":label,"found":bool(ret),
            "length_u16":n,"output_sha256":sha(data),"trace":delta})
    rows=[];resource_checks=[];matched=set()
    for loc in LOCALES:
        archive_path=f"Message/String_{loc}.sarc.zs";b=get(archive_path)
        assert sha(b)==dispatch["message_archives"][archive_path]
        plain,_=decompress(b,limit=64*1024*1024);_,entries=parse_sarc(plain)
        wanted={f"Remake/STR_Remake_{d}.msbt" for d in DOMAINS}
        files={name:blob for name,blob in entries if name in wanted}
        assert "Remake/STR_Remake_BodyColor.msbt" in files
        # Registry metadata is a fixture; all section data stays original.
        cursor=mem+0x10000;catalog={};record_index=[]
        for i,(member,blob) in enumerate(sorted(files.items())):
            sections=split_sections(blob);tags2=[tag for tag,_ in sections]
            assert tags2.count("LBL1")==tags2.count("TXT2")==1 and blob[12]==1
            header=cursor;desc=cursor+0x100
            cursor+=0x1000
            data_by_tag={}
            for j,(tag,body) in enumerate(sections):
                addr=cursor;cursor=(cursor+len(body)+15)&~15
                assert cursor<mem+size
                emu.mem_write(addr,body)
                ptr(desc+j*24,addr);u32(desc+j*24+12,len(body))
                data_by_tag[tag]=(addr,body)
            u32(header+0x20,tags2.index("LBL1"));u32(header+0x24,tags2.index("TXT2"))
            ptr(header+0x18,desc);emu.mem_write(header+0x10,bytes([blob[12]]))
            txt_addr,txt=data_by_tag["TXT2"];count=struct.unpack_from("<I",txt)[0]
            handle=array+i*16;ptr(handle,header);u32(handle+8,count)
            rec=records+i*0x100;name=member.split("/")[-1].encode("ascii")
            name_ptr=rec+0x10
            emu.mem_write(name_ptr,name+bytes(1));ptr(rec,vptr);ptr(rec+8,name_ptr)
            h=zlib.crc32(name);u32(rec+0x98,h);u32(rec+0x9c,i);record_index.append((h,rec))
            catalog[member]=(handle,data_by_tag,blob,{e["label"]:e for e in parse_msbt(blob)["entries"] if e["label"]})
        u32(owner+0x38,len(catalog));ptr(owner+0x40,array)
        u32(owner+0xf0,len(catalog));ptr(owner+0xf8,ptrs)
        for j,(_,rec) in enumerate(sorted(record_index)):ptr(ptrs+j*8,rec)
        ptr(query,vptr);ptr(query+8,keybuf)
        for domain in DOMAINS+("MissingControl",):
            member=f"Remake/STR_Remake_{domain}.msbt"
            emu.mem_write(keybuf,member.split("/")[-1].encode()+bytes(1))
            found=run(resource_entry,owner,query)
            assert found==(catalog[member][0] if member in catalog else 0),(loc,member,hex(found))
            resource_checks.append({"locale":loc,"member":member,"found":bool(found)})
            if not found:
                check_linked_core(loc,member,"Bromide_06426_0",None)
                continue
            handle,sections,blob,parsed=catalog[member]
            lbl_addr,lbl=sections["LBL1"];txt_addr,txt=sections["TXT2"]
            count=struct.unpack_from("<I",txt)[0];groups=struct.unpack_from("<I",lbl)[0]
            offsets=struct.unpack_from("<"+"I"*count,txt,4)
            for label in [f"Bromide_06426_{i}" for i in range(8)]+["Bromide_06426_999"]:
                emu.mem_write(keybuf,label.encode()+bytes(1));emu.mem_write(result,bytes([165])*16)
                run(label_entry,handle,keybuf,result)
                text_ptr,length=read(result,"<Qi")
                entry=parsed.get(label)
                if entry is None:
                    assert text_ptr==0,(loc,member,label,hex(text_ptr))
                    check_output(0,0,16)
                    check_linked_core(loc,member,label,None)
                    output_checks.append({"locale":loc,"member":member,"label":label,"mode":"missing","returned":False})
                    rows.append({"locale":loc,"member":member,"label":label,"found":False});continue
                idx=entry["index"];start=offsets[idx];end=offsets[idx+1] if idx+1<count else len(txt)
                assert text_ptr==txt_addr+start and length==(end-start+adjustment[1])//2
                assert 0<=length<=(end-start)//2
                actual=bytes(emu.mem_read(text_ptr,length*2)).decode("utf-16-le").rstrip(chr(0))
                visible,_,err=visible_msbt(actual)
                expected=visible_msbt(entry["text"])[0]
                assert not err and visible==expected,(loc,member,label,visible,expected,length)
                proof=pinned[(loc,member,label)]
                assert proof["text_index"]==idx and proof["text"]==visible and proof["msbt_sha256"]==sha(blob)
                check_linked_core(loc,member,label,visible)
                n,digest=check_output(text_ptr,length,max(16,length+1))
                output_checks.append({"locale":loc,"member":member,"label":label,"mode":"full","length_u16":n,"output_sha256":digest})
                if length>0 and not any(c in actual for c in (chr(14),chr(15))):
                    n,digest=check_output(text_ptr,length,min(length,4))
                    assert n==min(length,4)-1
                    output_checks.append({"locale":loc,"member":member,"label":label,"mode":"truncated","length_u16":n,"output_sha256":digest})
                matched.add((loc,member,label))
                rows.append({"locale":loc,"member":member,"label":label,"found":True,"index":idx,
                    "group_count":groups,"length_u16":length,"text":visible,"msbt_sha256":sha(blob),"raw_span_sha256":sha(txt[start:end])})
            # Confirm original section bytes were not modified by native code.
            for addr,body in sections.values():assert bytes(emu.mem_read(addr,len(body)))==body
    assert matched==set(pinned) and len(matched)==112
    assert sum(r["mode"]=="full" for r in output_checks)==112
    assert len(linked_core_cases)==644 and sum(r["found"] for r in linked_core_cases)==112
    assert core_formats[0]==644
    report={"schema":"acnh-native-msbt-lookup-v3","source_dispatch_sha256":sha((a.dispatch/"message-dispatch.json").read_bytes()),
        "resource_name_crc32_and_exact_comparison":True,"native_resource_lookup_executed":True,
        "native_label_lookup_executed":True,"original_msbt_sections_unchanged":True,"original_length_adjustment":adjustment,
        "resource_checks":resource_checks,"label_checks":rows,"linked_core_cases":linked_core_cases,"linked_core_case_count":len(linked_core_cases),"linked_core_hits":sum(r["found"] for r in linked_core_cases),"linked_core_misses":sum(not r["found"] for r in linked_core_cases),"native_message_core_single_execution":True,"native_item_caller_same_execution":False,"host_member_formatter_calls":core_formats[0],"output_checks":output_checks,"native_output_helper_executed":True,"host_memcpy_calls":host_copies[0],"native_memcpy_implementation_verified":False,"output_full_cases":sum(r["mode"]=="full" for r in output_checks),"output_truncated_cases":sum(r["mode"]=="truncated" for r in output_checks),"output_missing_cases":sum(r["mode"]=="missing" for r in output_checks),"matched":len(matched),"missing":sum(not r["found"] for r in rows),
        "synthetic_resource_registry_and_section_descriptors":True,"production_loader_verified":False,"promotion_authorized":False}
    a.out.mkdir(parents=True,exist_ok=False)
    (a.out/"native-msbt-lookup.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
    print("REMAKE_NATIVE_MSBT_LOOKUP",json.dumps({k:v for k,v in report.items() if k not in ("resource_checks","label_checks","output_checks","linked_core_cases")},ensure_ascii=False),flush=True)
if __name__=="__main__":main()
