#!/usr/bin/env python3
"""MetadataCore: reproduce R110 static native style mapping independently."""
import argparse,hashlib,json,sqlite3,zlib
from collections import Counter
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from acnh303_r100_nso_decode import decode
from acnh303_itemparam_field_recovery import BASE
from resource_upgrade_item_metadata import load
from resource_upgrade_full_metadata import export,field,compact
from resource_upgrade_inventory import sha256

STYLE=["None","Simple","Gorgeous","Cool","Cute","Active","Elegant"]
ZH=["无","简约","华丽","酷","可爱","活泼","优雅"]
EXPECTED=[5704,1665,341,596,975,1219,678]
# R108/R110 fixed native evidence; independent recheck, no dependency on PR artifact.
ANCHORS={
0x1a76ee4:("mov","w24, #0x5f24"),
0x1a76ee8:("movk","w24, #0x164a, lsl #16"),
0x1a76f84:("cmp","w10, w24"),
0x1a76fcc:("ldr","w25, [x8]"),
0x1a778e4:("ldr","x10, [x10, #0x100]"),
0x1a778f0:("ldr","w11, [x10]"),
0x1a778fc:("ldur","w8, [x29, #-0xc]"),
0x1a77900:("ldr","x10, [x10, #8]"),
0x1a77904:("strh","w8, [x10, w9, sxtw #1]")}
def crc(s):return zlib.crc32(s.encode("utf-8"))&0xffffffff
def build(root,out):
    root,out=root.resolve(),out.resolve()
    rom=root/"e10617820db06889e1638499478da0de_NCA/1"
    if out.is_relative_to(rom) or rom.is_relative_to(out):raise ValueError("output overlaps raw source")
    elf,nso,mapped,_,raw,_,rel=decode(root)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def ptr(va):
        r=rel.get(va-BASE,{})
        if r.get("type") not in ("RELR",1027) or r.get("symbol")!=0:raise ValueError("unverified relocation")
        return r["addend"]+BASE
    def string(va):
        a=va-BASE
        for start,b in mapped[1:]:
            if start<=a<start+len(b):
                p=a-start;k=b.find(b"\0",p,min(len(b),p+256))
                if k>=p:return b[p:k].decode("utf-8")
        raise ValueError("missing native string")
    anchors=[]
    for va,(m,o) in ANCHORS.items():
        b=raw(va-BASE,4);i=next(iter(cs.disasm(b,va-BASE)))
        assert (i.mnemonic,i.op_str)==(m,o),(hex(va),i.mnemonic,i.op_str)
        anchors.append(dict(va=hex(va),instruction=m+" "+o,raw_hex=b.hex(),evidence="original_nso_opcode"))
    assert ptr(0x4bc0100)==0x5326c78
    domains=[]
    for i in range(7):
        en=ptr(0x4a26c10+8*i);ja=ptr(0x4a26ca8+8*i)
        name=string(en);assert name==STYLE[i]
        domains.append(dict(style_index=i,label=name,label_ja=string(ja),label_zh=ZH[i],crc32=f"{crc(name):08X}",english_pointer_va=hex(en),japanese_pointer_va=hex(ja),evidence="relocation_backed_original_string_table"))
    lookup={int(x["crc32"],16):x["style_index"] for x in domains};assert len(lookup)==7
    im,items,ib=load(rom,rom,"ItemParam")
    nm,npcs,nb=load(rom,rom,"NmlNpcParam")
    assert hashlib.sha256(ib).hexdigest()=="9f31230158ab9ace881fe6e5c64579e206f5318646d8d77d8ac7c197abed3609"
    assert ib[11]==1
    def layout(m,h):return next((f["offset"],f["width_hint"]) for f in m["columns"] if f["crc32"]==h)
    assert layout(im,"164A5F24")== (140,4) and layout(im,"9BA040C2")== (144,4)
    assert layout(nm,"5EF86F1F")== (12,4) and layout(nm,"195815CF")== (16,4)
    outitems=[];outnpcs=[];scores=[];count=Counter();first=Counter()
    for r in items:
        a=int(r["hash_9BA040C2"]);b=int(r["hash_164A5F24"])
        j=lookup[b];count[j]+=1;first[a]+=1
        outitems.append(dict(item_id=int(r["hash_54706054"]),source_index=int(r["_row_index"]),style1_raw=a,style1_index=a if 0<=a<=6 else 0,style1_label_candidate=STYLE[a] if 0<=a<=6 else None,style2_crc32=f"{b:08X}",style2_index=j,style2_label=STYLE[j],style2_label_ja=domains[j]["label_ja"],style2_label_zh=ZH[j],source_row_sha256=r["_row_sha256"],runtime_verified=0))
    assert len(outitems)==len({r["item_id"] for r in outitems})==11178 and [count[i] for i in range(7)]==EXPECTED
    for r in npcs:
        a=int(r["hash_5EF86F1F"]);b=int(r["hash_195815CF"]);assert 1<=a<=6 and 1<=b<=6
        idx=int(r["_row_index"])
        outnpcs.append(dict(source_index=idx,res_name=r["hash_48EF0398"],style1_raw=a,style2_raw=b,style1_label_candidate=STYLE[a],style2_label_candidate=STYLE[b],source_row_sha256=r["_row_sha256"],semantic_status="scorer_parameter_binding_candidate"))
        # In 021DF720 both item operands read the same cache entry.
        for j in range(7):
            value=6.0 if a==b==j else 4.0 if a==j else 3.0 if b==j else 0.0
            scores.append(dict(source_index=idx,style2_index=j,static_pair_score=value,actual_preference=None))
    assert len(outnpcs)==417 and len(scores)==417*7
    out.mkdir(parents=True,exist_ok=False)
    def defs(*pairs):return [field(k,z) for k,z in pairs]
    tables={}
    with sqlite3.connect(out/"style_metadata.sqlite3") as db:
        db.execute("CREATE TABLE column_dictionary(table_name TEXT,ordinal INTEGER,column_name TEXT,description_zh TEXT NOT NULL,definition_json TEXT NOT NULL,PRIMARY KEY(table_name,column_name))")
        specs=[
        ("style_enum",defs(("style_index","原版风格编号"),("label","原版英文标签"),("label_ja","原版日文标签"),("label_zh","中文说明（人工译名）"),("crc32","英文标签 CRC32"),("english_pointer_va","英文原版字符串地址"),("japanese_pointer_va","日文原版字符串地址"),("evidence","来源证据")),domains,["style_index"]),
        ("style_writer_anchors",defs(("va","原版指令地址"),("instruction","原版反汇编指令"),("raw_hex","原版指令字节"),("evidence","证据等级")),anchors,["va"]),
        ("item_style",defs(("item_id","原版道具 ID"),("source_index","原版行索引"),("style1_raw","9BA040C2 原始 u32"),("style1_index","第一风格读取值"),("style1_label_candidate","第一风格名称候选"),("style2_crc32","164A5F24 原始 CRC32"),("style2_index","第二风格静态转换编号"),("style2_label","第二风格原版英文标签"),("style2_label_ja","第二风格原版日文标签"),("style2_label_zh","第二风格中文说明"),("source_row_sha256","原版行 SHA-256"),("runtime_verified","是否实机验证")),outitems,["item_id"]),
        ("npc_style",defs(("source_index","原版村民行索引"),("res_name","原版资源名"),("style1_raw","5EF86F1F 原始 u32"),("style2_raw","195815CF 原始 u32"),("style1_label_candidate","第一偏好标签候选"),("style2_label_candidate","第二偏好标签候选"),("source_row_sha256","原版行 SHA-256"),("semantic_status","语义证据状态")),outnpcs,["source_index"]),
        ("npc_style_score",defs(("source_index","原版村民行索引"),("style2_index","道具第二风格编号"),("static_pair_score","同一风格重复读取的静态子评分"),("actual_preference","实际偏好结果（未知）")),scores,["source_index","style2_index"])]
        for name,columns,rows,pk in specs:
            x=export(db,out,name,columns,rows,pk);tables[name]={"rows":x["rows"],"columns":x["columns"]}
        db.execute("CREATE VIEW item_npc_style_score AS SELECT n.source_index,n.res_name,i.item_id,i.style2_index,s.static_pair_score,s.actual_preference FROM npc_style n JOIN npc_style_score s USING(source_index) JOIN item_style i USING(style2_index)")
        for name,cols in (("column_dictionary",defs(("table_name","表名"),("ordinal","字段顺序"),("column_name","字段名"),("description_zh","中文说明"),("definition_json","字段定义"))),("item_npc_style_score",defs(("source_index","村民行索引"),("res_name","村民资源名"),("item_id","道具 ID"),("style2_index","道具第二风格编号"),("static_pair_score","静态子评分"),("actual_preference","实际偏好未知")))):
            db.executemany("INSERT INTO column_dictionary VALUES(?,?,?,?,?)",((name,i,d["column"],d["description_zh"],compact(d)) for i,d in enumerate(cols)))
        assert db.execute("SELECT count(*) FROM item_npc_style_score WHERE source_index=0").fetchone()[0]==11178
        db.commit();assert db.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
        schema=[dict(table_name=t,ordinal=i,column_name=k,description_zh=z,definition=json.loads(d)) for t,i,k,z,d in db.execute("SELECT * FROM column_dictionary ORDER BY table_name,ordinal")]
    (out/"schema_zh.json").write_text(json.dumps(schema,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    report=dict(schema="acnh-style-metadata-v1",tables=tables,style2_counts={STYLE[i]:count[i] for i in range(7)},style1_raw_counts=dict(first),logical_pair_count=417*11178,source_sha256={"ItemParam":hashlib.sha256(ib).hexdigest(),"NmlNpcParam":hashlib.sha256(nb).hexdigest(),"ELF":hashlib.sha256(elf).hexdigest(),"NSO":hashlib.sha256(nso).hexdigest()},runtime_verified=False,notes_zh="R110 原版 CRC 路径复算；第一风格/村民标签为候选；未恢复正式字段名，未证明实机缓存或完整偏好。",artifacts={p.name:sha256(p) for p in sorted(out.iterdir()) if p.is_file()})
    (out/"manifest.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8");print(compact(report))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--root",type=Path,required=True);p.add_argument("--out",type=Path,required=True);a=p.parse_args();build(a.root,a.out)
