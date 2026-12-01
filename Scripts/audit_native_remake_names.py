#!/usr/bin/env python3
"""Reproduce native Kind domain and exact body-label candidates from pinned originals."""
import argparse, hashlib, json, sqlite3, sys, zlib, struct
from pathlib import Path
from collections import Counter, defaultdict

BASE=0x100000
SOURCE="44ce9d269638f953429b37086195893724b9100c"
ELF_SHA="145903c25d37a7c90e8818440bcf462b3dca490e11e45cf435605ab00d709664"
NSO_SHA="68c7fbeda353f8e4a283eac6a9b99e713e72a327048214bf6a4e7214616b87c1"
ITEM_SHA="9f31230158ab9ace881fe6e5c64579e206f5318646d8d77d8ac7c197abed3609"
MEMBER="Remake/STR_Remake_BodyColor.msbt"
LOCALES="CNzh TWzh JPja KRko USen EUen USes EUes USfr EUfr EUde EUit EUnl EUru".split()
def sha(b):return hashlib.sha256(b).hexdigest()
def crc(s):return zlib.crc32(s.encode("utf-8"))
def main():
    p=argparse.ArgumentParser();p.add_argument("--upstream",required=True,type=Path);p.add_argument("--audit",required=True,type=Path);p.add_argument("--out",required=True,type=Path);a=p.parse_args()
    sys.path.insert(0,str(a.upstream/"Scripts"))
    from acnh303_item_resource_v12 import table,field,text
    from acnh303_r100_nso_decode import decode
    from acnh303_round11_elf_xref import parse_elf,get_bytes_va
    from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
    elf,nso,mapped,segments,raw,tags,rel=decode(a.upstream)
    assert sha(elf)==ELF_SHA and sha(nso)==NSO_SHA,(sha(elf),sha(nso))
    es=parse_elf(elf);elfbase=min(s["vaddr"] for s in es)&~0xfff
    start,code=mapped[0];ex=[s for s in es if s["flags"]&1]
    for i in range(0,len(code),4096):
        b=code[i:i+4096];assert get_bytes_va(elf,ex,elfbase+start+i,len(b))==b
    def ptr(p):
        r=rel[p];assert r["symbol"]==0 and r["type"] in ("RELR",1027) and isinstance(r["addend"],int),r
        return r["addend"]
    def cstr(va):
        for start,b in mapped[1:]:
            if start<=va<start+len(b):
                off=va-start;end=b.find(b"\0",off,min(off+256,len(b)))
                assert end>=off
                return b[off:end].decode("utf8")
        raise ValueError("unmapped string")
    assert ptr(0x04bc00c8-BASE)==0x05326ec0-BASE,rel[0x04bc00c8-BASE]
    en=ptr(0x04bb8f90-BASE)+0x830;ja=0x491cb20+0x1260
    assert en+BASE==0x0495c4b0 and ja+BASE==0x04a1dd80
    kr,kc,ks,_=table(a.upstream,"ItemKind")
    ir,ic,items,_=table(a.upstream,"ItemParam")
    assert len(ks)==189 and len(items)==11178 and sha(ir)==ITEM_SHA
    assert ic["5270EB75"]==(112,4),ic["5270EB75"]
    domains=[]
    for i,b in enumerate(ks):
        english=cstr(ptr(en+i*8));japanese=cstr(ptr(ja+i*8))
        assert english==text(field(b,kc,"87BF00E8")) and japanese==text(field(b,kc,"036E8EBE"))
        domains.append((i,english,japanese,crc(english),crc(japanese),int.from_bytes(field(b,kc,"54706054"),"little"),sha(b)))
    assert len({r[3] for r in domains})==len({r[4] for r in domains})==189
    lookup={r[3]:r for r in domains};jp_lookup={r[4]:r for r in domains}
    mapping={}
    for ordinal,b in enumerate(items):
        item=int.from_bytes(field(b,ic,"54706054"),"little")
        h=int.from_bytes(field(b,ic,"5270EB75"),"little")
        assert item not in mapping and h in lookup
        mapping[item]=(ordinal,lookup[h][0],h,sha(b))
    assert len(mapping)==11178
    # Report actual native header selector; do not equate English and Japanese CRC domains.
    header_selector=ir[11]
    english_hits=sum(r[2] in lookup for r in mapping.values())
    japanese_hits=sum(r[2] in jp_lookup for r in mapping.values())
    md=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def instruction(va):
        b=raw(va-BASE,4);ins=next(md.disasm(b,va-BASE),None);assert ins
        return {"ghidra_va":hex(va),"bytes":b.hex(),"mnemonic":ins.mnemonic,"operands":ins.op_str}
    writer=instruction(0x01a74618);assert writer["mnemonic"]=="strh" and writer["operands"].replace(" ","")=="w8,[x10,w9,sxtw#1]",writer
    windows={hex(lo):[instruction(x) for x in range(lo,hi,4)] for lo,hi in ((0x01a68488,0x01a684d0),(0x01a74014,0x01a74130),(0x01a74524,0x01a74620))}
    audit=json.loads(a.audit.read_text("utf8"))
    assert audit["source_commit"]=="08e203a20befe5536ffc723b33e38b342b5f5b58"
    assert audit["slot_count"]==len(audit["slots"])==11985
    assert audit["localized_candidate_count"]==len(audit["localized_candidates"])==114198
    from audit_item_remake_names import get,parse_sarc,parse_msbt,decompress,visible_msbt
    shared_members={"Remake/STR_Remake_BodyColorCommon.msbt","Remake/STR_Remake_FabricColorCommon.msbt","Remake/STR_Remake_PartsCommon.msbt","Remake/STR_Remake_CmnFabricCategory.msbt"}
    fabric_member="Remake/STR_Remake_FabricColor.msbt"
    all_members={MEMBER,fabric_member}|shared_members
    original={};source_hashes={};label_sets=defaultdict(dict);shared=[]
    assert audit["source_sha256"]["Bcsv/ItemKind.bcsv"]==sha(kr)
    for loc in LOCALES:
        relpath=f"Message/String_{loc}.sarc.zs";b=get(relpath)
        assert sha(b)==audit["source_sha256"][relpath],relpath
        source_hashes[relpath]=sha(b)
        plain,_=decompress(b,limit=64*1024*1024);_,entries=parse_sarc(plain)
        found=set()
        for member,msbt in entries:
            if member not in all_members:continue
            assert member not in found;found.add(member);digest=sha(msbt)
            labels=set()
            for entry in parse_msbt(msbt)["entries"]:
                label=entry["label"];assert label not in labels;labels.add(label)
                txt,_,errors=visible_msbt(entry["text"])
                row=(loc,member,label,entry["index"],txt,errors,digest)
                original[loc,member,label]=row
                if member in shared_members:shared.append(row)
            label_sets[member][loc]=labels
        assert found==all_members,(loc,found)
    parity={m:len({frozenset(s) for s in ls.values()})==1 for m,ls in label_sets.items()}
    # Inventory shared keys separately; there is no proof of the runtime fallback relation.
    fabric_candidates=[]
    slots=[];localized=[];seen=set();counts=Counter()
    for r in audit["slots"]:
        item,selector,index=r["item_id"],r["selector"],r["index"];key=(item,selector,index)
        assert key not in seen and item in mapping and selector in ("body","fabric") and 0<=index<8
        seen.add(key)
        kind=domains[mapping[item][1]][1]
        # 0277D6C4 projects IDs; use only an explicitly ordinary zero-flag instance.
        # The name key is static, and this audit is restricted to CNzh-seeded previous candidates.
        expected=f"{kind}_{item:05d}_{index}" if selector=="body" else None
        exact=selector=="body" and any((loc,MEMBER,expected) in original for loc in LOCALES)
        status=("exact_ordinary_body_label" if exact else "missing_expected_body_label") if selector=="body" else "fabric_formatter_unverified"
        if selector=="fabric":
            candidate=f"{kind}_{item:05d}_{index}"
            for loc in LOCALES:
                hit=original.get((loc,fabric_member,candidate))
                if hit:fabric_candidates.append((item,selector,index,*hit))
        counts[status]+=1
        slots.append((item,selector,index,expected,status,len(r["labels"])))
        if exact:
            for loc in LOCALES:
                hit=original.get((loc,MEMBER,expected))
                if not hit:continue
                _,_,_,text_index,txt,errors,digest=hit
                if errors or not txt:continue
                localized.append((item,selector,index,loc,MEMBER,expected,text_index,txt,digest))
    a.out.mkdir(parents=True,exist_ok=False)
    dbpath=a.out/"native-remake-names.sqlite3"
    with sqlite3.connect(dbpath) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript("""
        CREATE TABLE native_kind(native_index INTEGER PRIMARY KEY,english TEXT NOT NULL UNIQUE,japanese TEXT NOT NULL,english_crc32 INTEGER NOT NULL UNIQUE,japanese_crc32 INTEGER NOT NULL UNIQUE,bcsv_id INTEGER NOT NULL,row_sha256 TEXT NOT NULL);
        CREATE TABLE item_kind(item_id INTEGER PRIMARY KEY,source_row INTEGER NOT NULL UNIQUE,native_index INTEGER NOT NULL REFERENCES native_kind,raw_crc32 INTEGER NOT NULL,row_sha256 TEXT NOT NULL);
        CREATE TABLE remake_slot(item_id INTEGER NOT NULL REFERENCES item_kind,selector TEXT NOT NULL,index_value INTEGER NOT NULL,expected_label TEXT,status TEXT NOT NULL,candidate_count INTEGER NOT NULL,PRIMARY KEY(item_id,selector,index_value));
        CREATE TABLE body_name(item_id INTEGER NOT NULL,selector TEXT NOT NULL CHECK(selector='body'),index_value INTEGER NOT NULL,locale TEXT NOT NULL,member TEXT NOT NULL,label TEXT NOT NULL,text_index INTEGER NOT NULL,text TEXT NOT NULL,msbt_sha256 TEXT NOT NULL,PRIMARY KEY(item_id,selector,index_value,locale),FOREIGN KEY(item_id,selector,index_value) REFERENCES remake_slot);
        CREATE TABLE shared_name_source(locale TEXT NOT NULL,member TEXT NOT NULL,label TEXT NOT NULL,text_index INTEGER NOT NULL,text TEXT,malformed_controls INTEGER NOT NULL,msbt_sha256 TEXT NOT NULL,PRIMARY KEY(locale,member,label));
        CREATE TABLE fabric_name_candidate(item_id INTEGER NOT NULL,selector TEXT NOT NULL CHECK(selector=\'fabric\'),index_value INTEGER NOT NULL,locale TEXT NOT NULL,member TEXT NOT NULL,label TEXT NOT NULL,text_index INTEGER NOT NULL,text TEXT,malformed_controls INTEGER NOT NULL,msbt_sha256 TEXT NOT NULL,PRIMARY KEY(item_id,selector,index_value,locale),FOREIGN KEY(item_id,selector,index_value) REFERENCES remake_slot);
        """)
        db.executemany("INSERT INTO native_kind VALUES(?,?,?,?,?,?,?)",domains)
        db.executemany("INSERT INTO item_kind VALUES(?,?,?,?,?)",[(k,*v) for k,v in mapping.items()])
        db.executemany("INSERT INTO remake_slot VALUES(?,?,?,?,?,?)",slots)
        db.executemany("INSERT INTO body_name VALUES(?,?,?,?,?,?,?,?,?)",localized)
        db.executemany("INSERT INTO shared_name_source VALUES(?,?,?,?,?,?,?)",shared)
        db.executemany("INSERT INTO fabric_name_candidate VALUES(?,?,?,?,?,?,?,?,?,?)",fabric_candidates)
        assert db.execute("PRAGMA integrity_check").fetchone()[0]=="ok" and not db.execute("PRAGMA foreign_key_check").fetchall()
        assert db.execute("SELECT count(*) FROM remake_slot").fetchone()[0]==11985
    report={"schema":"acnh-native-remake-name-evidence-v1","upstream_commit":SOURCE,"elf_sha256":ELF_SHA,"nso_sha256":NSO_SHA,"itemparam_sha256":sha(ir),"itemkind_sha256":sha(kr),"prior_candidate_sha256":sha(a.audit.read_bytes()),"native_kind_count":189,"item_count":len(mapping),"itemparam_header_byte_11":header_selector,"english_crc_hits":english_hits,"japanese_crc_hits":japanese_hits,"used_kind_count":len({r[1] for r in mapping.values()}),"kind_got_alias_verified":True,"writer":writer,"slot_count":len(slots),"slot_status":dict(counts),"localized_exact_body_names":len(localized),"shared_original_names":len(shared),"shared_members":sorted(shared_members),"fabric_exact_key_candidates":len(fabric_candidates),"locale_key_parity":parity,"archive_sha256":source_hashes,"sqlite_sha256":sha(dbpath.read_bytes()),"scope":"ordinary zero-flag item ID and static original CRC join; all 14 original locale archives matched to prior audit digests; fabric exact key candidates and shared source inventory only; no runtime array read, shared fallback or fabric formatter proof","runtime_verified":False}
    (a.out/"manifest.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf8")
    (a.out/"native-writer-windows.json").write_text(json.dumps(windows,indent=2)+"\n")
    print(json.dumps(report,ensure_ascii=False))
if __name__=="__main__":main()
