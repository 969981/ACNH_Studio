#!/usr/bin/env python3
"""Verify and package full metadata without losing original bytes."""
import hashlib,json,sqlite3,sys
from pathlib import Path
import zstandard
root=Path(sys.argv[1])
def sha(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):h.update(b)
    return h.hexdigest()
i=json.loads((root/"items/manifest.json").read_text("utf-8"))
n=json.loads((root/"villagers/manifest.json").read_text("utf-8"))
f=json.loads((root/"full/manifest.json").read_text("utf-8"))
assert i["items"]==11178 and i["itemparam_fields"]==107 and i["name_slots"]==156492
assert n["normal"]==417 and n["special"]==74 and n["name_slots"]==6874
assert f["raw_field_count"]==447
assert f["tables"]["items_full"]["rows"]==11178
assert f["tables"]["villagers_full"]["rows"]==417 and f["tables"]["special_npcs_full"]["rows"]==74
for sub,m in (("items",i),("villagers",n),("full",f)):
    for p,h in m["artifacts"].items():
        assert sha(root/sub/p)==h,(sub,p)
with sqlite3.connect(root/"villagers/villager_metadata.sqlite3") as db:
    assert db.execute("SELECT count(*) FROM npc_name JOIN npc USING(npc_type,source_index) WHERE npc_type='normal' AND npc_name.name IS NOT NULL").fetchone()[0]==5838
report={"source_original_commit":"48f6c579c52ad3a4fe1d12957b0e3060f2244d76","metadata_source_commit":"f2b519df1083e822432cb0362366437ff2ac0330","counts":{"items":i["items"],"normal_npcs":n["normal"],"special_rows":n["special"],"item_fields":i["fields"],"npc_fields":n["fields"],"sql_columns_zh":f["sql_column_definitions"],"item_name_slots":i["name_slots"],"npc_name_slots":n["name_slots"]},"files":{}}
for p in sorted(root.rglob("*")):
    if not p.is_file():continue
    rel=p.relative_to(root).as_posix()
    h=sha(p);size=p.stat().st_size
    if p.suffix==".sqlite3":
        with sqlite3.connect(p) as db:
            assert db.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
    if p.suffix==".sqlite3" or size>=90*1024*1024:
        target=p.with_name(p.name+".zst")
        with p.open("rb") as src,target.open("xb") as dst:
            zstandard.ZstdCompressor(level=10,write_checksum=True).copy_stream(src,dst)
        with target.open("rb") as src,zstandard.ZstdDecompressor().stream_reader(src) as reader:
            check=hashlib.sha256()
            for b in iter(lambda:reader.read(1024*1024),b""):check.update(b)
        assert check.hexdigest()==h
        p.unlink()
        p=target
    if p.stat().st_size>=95*1024*1024:raise ValueError("Git file too large "+str(p))
    report["files"][p.relative_to(root).as_posix()]={"sha256":sha(p),"bytes":p.stat().st_size,"original_path":rel,"original_sha256":h,"original_bytes":size}
(root/"publication-manifest.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
print(json.dumps(report["counts"],ensure_ascii=False))
