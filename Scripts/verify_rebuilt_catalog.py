#!/usr/bin/env python3
"""Validate real rebuilt catalog and prepare Git-sized payloads."""
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import zstandard

root=Path(sys.argv[1]).resolve()
dbpath=root/"catalog.sqlite3"
db=sqlite3.connect(dbpath)
try:
    assert db.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
    assert not db.execute("PRAGMA foreign_key_check").fetchall()
    expected={
        "SELECT COUNT(*) FROM item":11178,
        "SELECT COUNT(*) FROM npc WHERE npc_type='normal'":417,
        "SELECT COUNT(*) FROM npc WHERE npc_type='special'":72,
        "SELECT COUNT(*) FROM npc_source":491,
        "SELECT COUNT(*) FROM npc_source WHERE table_name='SpNpcParam'":74,
        "SELECT COUNT(*) FROM item_locale":156492,
        "SELECT COUNT(*) FROM npc_locale":6846,
        "SELECT COUNT(*) FROM bcsv_row WHERE name='RecipeCraftParam'":924,
        "SELECT COUNT(DISTINCT locale) FROM msbt":14,
        "SELECT COUNT(*) FROM npc_locale JOIN npc USING(res_name) WHERE npc_type='normal' AND status='exact_label'":5838,
    }
    results={}
    for query,count in expected.items():
        actual=db.execute(query).fetchone()[0]
        if actual!=count: raise ValueError(f"{query}: {actual} != {count}")
        results[query]=actual
    dup=dict(db.execute("SELECT res_name, count(*) FROM npc_source GROUP BY res_name HAVING count(*)>1"))
    if dup!={"NpcSpTkk":2,"NpcSpRcm":2}: raise ValueError(f"Unexpected duplicates {dup}")
finally:
    db.close()
shards=list(root.glob("items.*.json"))+list(root.glob("villagers.*.json"))
if len(shards)!=30: raise ValueError("Expected 28 locale and 2 core JSON files")
def sha(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""): h.update(chunk)
    return h.hexdigest()
original_sha=sha(dbpath)
compressed=dbpath.with_suffix(".sqlite3.zst")
with dbpath.open("rb") as src,compressed.open("wb") as out:
    zstandard.ZstdCompressor(level=10,write_checksum=True).copy_stream(src,out)
with compressed.open("rb") as f:
    with zstandard.ZstdDecompressor().stream_reader(f) as reader:
        h=hashlib.sha256()
        for chunk in iter(lambda:reader.read(1024*1024),b""): h.update(chunk)
if h.hexdigest()!=original_sha: raise ValueError("Compressed DB round trip mismatch")
dbpath.unlink()
report={"source_commit":"48f6c579c52ad3a4fe1d12957b0e3060f2244d76",
        "counts":results,"duplicate_special_resource_names":dup,"sqlite_integrity":"ok",
        "sqlite_uncompressed_sha256":original_sha,"files":{}}
for p in sorted(root.iterdir()):
    if not p.is_file(): continue
    if p.stat().st_size>=95*1024*1024: raise ValueError(f"File too large for regular Git: {p}")
    report["files"][p.name]={"sha256":sha(p),"bytes":p.stat().st_size}
(root/"publication-manifest.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n",encoding="utf-8")
print(json.dumps(results,indent=2))
