#!/usr/bin/env python3
"""Reproduce native AITag rank tables without historical sidecar dependencies."""
import argparse,hashlib,json,sqlite3,zlib
from collections import Counter
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from acnh303_r100_nso_decode import decode
from acnh303_itemparam_field_recovery import BASE
from resource_upgrade_item_metadata import load
from resource_upgrade_full_metadata import export,field,compact
from resource_upgrade_inventory import sha256

RANKS=(("S","12D4D7A6",305),("A","E8C448B2",284),("B","FA71E75C",291),("C","42CD8039",298))
NAMES=("S","A","B","C","None")
ZH=dict(zip("Spring Summer Autumn Winter China BirthdayParty ReadingBook Sleeping CatchingInsect None Japanese Fishing Usually Fashionable RainWear BirthdayPartyMain Countdown SnowWear Sports Yoga Sunbathing Concert TempCreate_BO TempCreate_HA TempCreate_KO TempCreate_ZK TempCreate_FU TempCreate_GE TempCreate_OT TempCreate_AN TempCreate_All Easter Fireworks Doctor Nurse Halloween Student Harvest_Party Harvest_Cook Christmas Chef Restaurant Cafe Boutique Carnival Patient Float Fes Fes_First Hula Teacher".split(),"春季 夏季 秋季 冬季 中式 生日会 阅读 就寝 捕虫 无 日式 钓鱼 日常 时尚 雨具 生日会主角 跨年 雪地装备 运动 瑜伽 日光浴 演唱会 临时生成_BO 临时生成_HA 临时生成_KO 临时生成_ZK 临时生成_FU 临时生成_GE 临时生成_OT 临时生成_AN 临时生成_通用 复活节 烟花大会 医生 接待 万圣节 学生 丰收节聚餐 丰收节烹饪 圣诞节 厨师 餐厅店员 咖啡店员 服装店员 狂欢节 患者 海边 音乐节 首次音乐节 草裙舞 教师".split()))
ANCHORS={0x1acbb04:"add x24, x24, #0x8f0",0x1acbb24:"cmp x26, #0x33",0x1acbb2c:"add x8, x24, x26, lsl #3",0x1acbb38:"ldr x20, [x8, #0x1f0]",0x1acbbe4:"stp w9, w26, [x8]",0x1acbe58:"ldr w0, [x8, #4]"}
def crc(s):return zlib.crc32(s.encode("utf-8"))&0xffffffff
def rank(masks,tag):
    if not 0<=tag<51:return 4
    return next((i for i,m in enumerate(masks) if m&(1<<tag)),4)
def build(root,out,style):
    root,out,style=(p.resolve() for p in (root,out,style))
    rom=root/"e10617820db06889e1638499478da0de_NCA/1"
    if out.is_relative_to(rom) or rom.is_relative_to(out) or style.is_relative_to(out) or out.is_relative_to(style.parent):raise ValueError("output overlap")
    elf,nso,mapped,_,raw,_,rel=decode(root)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    evidence=[]
    for va,expected in ANCHORS.items():
        b=raw(va-BASE,4);i=next(iter(cs.disasm(b,va-BASE)))
        assert i.mnemonic+" "+i.op_str==expected,(hex(va),i.mnemonic,i.op_str)
        evidence.append(dict(va=hex(va),instruction=expected,raw_hex=b.hex()))
    def native_string(va):
        r=rel[va-BASE];assert r["type"] in ("RELR",1027) and r["symbol"]==0
        a=r["addend"]
        for start,b in mapped[1:]:
            if start<=a<start+len(b):
                p=a-start;k=b.find(b"\0",p,min(len(b),p+128))
                if k>=p:return b[p:k].decode("utf-8"),a+BASE
        raise ValueError("missing native label")
    tm,tags,tb=load(rom,rom,"AITag")
    im,items,ib=load(rom,rom,"ItemParam")
    nm,npcs,nb=load(rom,rom,"NmlNpcParam")
    assert hashlib.sha256(ib).hexdigest()=="9f31230158ab9ace881fe6e5c64579e206f5318646d8d77d8ac7c197abed3609"
    assert hashlib.sha256(nb).hexdigest()=="5a68a96c7962058ec8119536b53a713acd125747d2c6f2c057d8c788d5f3a797"
    source={r["hash_87BF00E8"]:r for r in tags};assert len(source)==len(tags)==51
    domain=[]
    for bit in range(51):
        va=0x4a35ae0+bit*8;label,a=native_string(va);r=source[label]
        domain.append(dict(tag_bit=bit,unique_id=int(r["hash_54706054"]),label=label,label_ja=r["hash_977ADFCE"],label_zh=ZH[label],label_crc32=f"{crc(label):08X}",group_crc32=f'{int(r["hash_A8EACF70"]):08X}',source_index=int(r["_row_index"]),source_row_sha256=r["_row_sha256"],pointer_va=hex(va),string_va=hex(a)))
    assert len({x["label"] for x in domain})==51
    layout={f["crc32"]:(f["offset"],f["width_hint"]) for f in im["columns"]}
    for label,h,off in RANKS:assert layout[h]==(off,7) and crc("AITagBitRank"+label+" u8")==int(h,16)
    # R128 getter order; keep full physical seven-byte spans and overlap evidence.
    src=root/"derived/3.0.3/ghidra12.2/c/0e/007b0ea4.c"
    getter_source=src.read_bytes()
    assert all(x in getter_source for x in (b"uVar2 < 0x33",b"puVar3 + 7",b"puVar3 + 0xe",b"puVar3 + 0x15",b"return 4;"))
    for t in range(51):
        for k in range(4):
            ms=[0]*4;ms[k]=1<<t;assert rank(ms,t)==k
        assert rank([1<<t]*4,t)==0 and rank([0]*4,t)==4
    assert rank([2**56-1]*4,51)==rank([2**56-1]*4,-1)==4
    masks=[];byid={};counts=Counter();overlap=0;padding=Counter()
    for r in items:
        ident=int(r["hash_54706054"]);off=int(r["_row_offset_raw"])
        spans=[ib[off+p:off+p+7] for _,_,p in RANKS];ms=[int.from_bytes(s,"little") for s in spans]
        byid[ident]=ms
        for label,m in zip(NAMES,ms):padding[label]+=bool(m>>51)
        masks.append(dict(item_id=ident,source_index=int(r["_row_index"]),rank_s_hex=spans[0].hex(),rank_a_hex=spans[1].hex(),rank_b_hex=spans[2].hex(),rank_c_hex=spans[3].hex(),source_row_sha256=r["_row_sha256"]))
    assert len(byid)==11178
    def rank_records():
        nonlocal overlap
        for ident,ms in sorted(byid.items()):
            for t in range(51):
                hits=sum(bool(m&(1<<t)) for m in ms)
                k=rank(ms,t);counts[NAMES[k]]+=1;overlap+=hits>1
                yield dict(item_id=ident,tag_bit=t,rank_index=k,rank_label=NAMES[k],hit_count=hits)
    nr=[]
    for r in npcs:
        a=int(r["hash_A54F92FD"]);b=int(r["hash_E2EFE82D"])
        nr.append(dict(source_index=int(r["_row_index"]),npc_id=int(r["hash_54706054"]),res_name=r["hash_48EF0398"],tag1_raw=a,tag2_raw=b,tag1_label_candidate=domain[a]["label"] if 0<=a<51 else None,tag2_label_candidate=domain[b]["label"] if 0<=b<51 else None,source_row_sha256=r["_row_sha256"],status="numeric_bit_index_candidate"))
    assert len(nr)==417
    sm=json.loads((style.parent/"manifest.json").read_text("utf-8"))
    assert sm["schema"]=="acnh-style-metadata-v1" and sm["source_sha256"]["ItemParam"]==hashlib.sha256(ib).hexdigest() and sm["source_sha256"]["NmlNpcParam"]==hashlib.sha256(nb).hexdigest() and sm["artifacts"][style.name]==sha256(style)
    out.mkdir(parents=True,exist_ok=False)
    def defs(*pairs):return [field(k,z) for k,z in pairs]
    tables={}
    with sqlite3.connect(out/"aitag_metadata.sqlite3") as db,sqlite3.connect(style.as_uri()+"?mode=ro",uri=True) as st:
        assert st.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
        db.execute("CREATE TABLE column_dictionary(table_name TEXT,ordinal INTEGER,column_name TEXT,description_zh TEXT NOT NULL,definition_json TEXT NOT NULL,PRIMARY KEY(table_name,column_name))")
        specs=[
        ("aitag_domain",defs(("tag_bit","原版标签位索引"),("unique_id","BCSV 原版唯一编号"),("label","原版英文标签"),("label_ja","原版日文标签"),("label_zh","中文说明（人工译名）"),("label_crc32","标签 CRC32"),("group_crc32","原版标签分组 CRC32"),("source_index","原版行索引"),("source_row_sha256","原版行 SHA-256"),("pointer_va","原版重定位指针地址"),("string_va","原版字符串地址")),domain,["tag_bit"]),
        ("aitag_native_anchors",defs(("va","原版指令地址"),("instruction","原版反汇编指令"),("raw_hex","指令字节")),evidence,["va"]),
        ("item_aitag_masks",defs(("item_id","道具 ID"),("source_index","原版行索引"),("rank_s_hex","S 级完整七字节位图"),("rank_a_hex","A 级完整七字节位图"),("rank_b_hex","B 级完整七字节位图"),("rank_c_hex","C 级完整七字节位图"),("source_row_sha256","原版行 SHA-256")),masks,["item_id"]),
        ("item_aitag_rank",defs(("item_id","道具 ID"),("tag_bit","原版标签位索引"),("rank_index","首次命中等级（0至4）"),("rank_label","原版等级标签（None表示未命中）"),("hit_count","四个位图命中数量")),rank_records(),["item_id","tag_bit"]),
        ("npc_aitag_candidates",defs(("source_index","原版村民行索引"),("npc_id","原版村民 ID"),("res_name","原版资源名"),("tag1_raw","A54F92FD 原始值"),("tag2_raw","E2EFE82D 原始值"),("tag1_label_candidate","按原版位索引的名称候选"),("tag2_label_candidate","按原版位索引的名称候选"),("source_row_sha256","原版行 SHA-256"),("status","语义证据状态")),nr,["source_index"])]
        # Copy only explicitly selected style rows, including their validated schema.
        for table in ("item_style","npc_style_score"):
            cols=[json.loads(r[0]) for r in st.execute("SELECT definition_json FROM column_dictionary WHERE table_name=? ORDER BY ordinal",(table,))]
            keys=[d["column"] for d in cols]
            rows=(dict(zip(keys,row)) for row in st.execute("SELECT * FROM "+table))
            x=export(db,out,table,cols,rows,["item_id"] if table=="item_style" else ["source_index","style2_index"]);tables[table]={"rows":x["rows"],"columns":x["columns"]}
        for name,cols,rows,pk in specs:
            x=export(db,out,name,cols,rows,pk);tables[name]={"rows":x["rows"],"columns":x["columns"]}
        assert sum(counts.values())==11178*51
        db.execute("CREATE VIEW npc_item_preference_candidates AS SELECT n.source_index,n.npc_id,n.res_name,i.item_id,i.style2_index,s.static_pair_score,a.rank_index AS tag1_rank_candidate,b.rank_index AS tag2_rank_candidate,NULL AS actual_preference FROM npc_aitag_candidates n JOIN npc_style_score s USING(source_index) JOIN item_style i USING(style2_index) LEFT JOIN item_aitag_rank a ON a.item_id=i.item_id AND a.tag_bit=n.tag1_raw LEFT JOIN item_aitag_rank b ON b.item_id=i.item_id AND b.tag_bit=n.tag2_raw")
        for name,cols in (("column_dictionary",defs(("table_name","表名"),("ordinal","字段顺序"),("column_name","字段名"),("description_zh","中文说明"),("definition_json","字段定义"))),("npc_item_preference_candidates",defs(("source_index","原版村民行"),("npc_id","村民 ID"),("res_name","村民资源名"),("item_id","道具 ID"),("style2_index","道具第二风格"),("static_pair_score","静态风格子评分"),("tag1_rank_candidate","标签一等级候选"),("tag2_rank_candidate","标签二等级候选"),("actual_preference","实际偏好未验证")))):
            db.executemany("INSERT INTO column_dictionary VALUES(?,?,?,?,?)",((name,i,d["column"],d["description_zh"],compact(d)) for i,d in enumerate(cols)))
        assert db.execute("SELECT count(*) FROM npc_item_preference_candidates WHERE source_index=0").fetchone()[0]==11178
        db.commit();assert db.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
        schema=[dict(table_name=t,ordinal=i,column_name=k,description_zh=z,definition=json.loads(d)) for t,i,k,z,d in db.execute("SELECT * FROM column_dictionary ORDER BY table_name,ordinal")]
    (out/"schema_zh.json").write_text(json.dumps(schema,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    report=dict(schema="acnh-aitag-metadata-v1",tables=tables,rank_distribution=dict(counts),overlapping_rank_cells=overlap,padding_nonzero_rows=dict(padding),npc_tag1_values=dict(Counter(r["tag1_raw"] for r in nr)),npc_tag2_values=dict(Counter(r["tag2_raw"] for r in nr)),logical_pairs=417*11178,source_sha256={"AITag":hashlib.sha256(tb).hexdigest(),"ItemParam":hashlib.sha256(ib).hexdigest(),"NmlNpcParam":hashlib.sha256(nb).hexdigest(),"NSO":hashlib.sha256(nso).hexdigest(),"ELF":hashlib.sha256(elf).hexdigest(),"rank_getter_c":hashlib.sha256(getter_source).hexdigest(),"style_database":sha256(style)},runtime_verified=False,notes_zh="R108 标签原版指针表及 R128 位图模型独立复验。保留四级全部位图和重叠位；None 表示未命中，不等于原版 None 标签。NPC 两字段的真实枚举绑定及实际偏好未证。",artifacts={p.name:sha256(p) for p in sorted(out.iterdir()) if p.is_file()})
    (out/"manifest.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8");print(compact(report))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--root",type=Path,required=True);p.add_argument("--out",type=Path,required=True);p.add_argument("--style",type=Path,required=True);a=p.parse_args();build(a.root,a.out,a.style)
