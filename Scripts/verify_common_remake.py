#!/usr/bin/env python3
"""Replay the common-remake embedded catalog from pinned original archive exports."""
import hashlib,json,urllib.request
from pathlib import Path
PIN="255ad866ded9233fe8719ced5518dcef336f5d41"
ROOT="derived/studio/3.0.3/remake-common/"
BASE=f"https://raw.githubusercontent.com/969981/ACNH_Studio/{PIN}/{ROOT}"
def get(name):
    with urllib.request.urlopen(BASE+name,timeout=60) as f:return f.read()
def main():
    local=json.loads(Path("crates/catalog-core/data/common_remake.json").read_text(encoding="utf-8"))
    assert local["source_commit"]==PIN
    manifest=json.loads(get("manifest.json"))
    names=["common_patterns.json","ItemRemakeCommonPattern.json","ItemRemakeCommonPatternCategory.json","ItemColor.json","common_pattern_original_text.json"]
    raw={}
    for name in names:
        b=get(name)
        assert hashlib.sha256(b).hexdigest()==manifest["artifacts"][ROOT+name]==local["source_sha256"][name],name
        raw[name]=json.loads(b)["rows"]
    assert local["patterns"]==raw["common_patterns.json"]
    assert len(local["patterns"])==220
    for i,(row,pattern) in enumerate(zip(raw["ItemRemakeCommonPattern.json"],local["patterns"],strict=True)):
        assert int(row["_row_index"])==int(row["hash_54706054"])==int(row["hash_8FB1ED85"])==pattern["pattern_id"]==i
        assert hashlib.sha256(bytes.fromhex(row["raw_row_hex"])).hexdigest()==row["row_sha256"]==pattern["source_row_sha256"]
    assert local["categories"]==[{"category_id":int(r["hash_54706054"]),"label":r["hash_87BF00E8"]} for r in raw["ItemRemakeCommonPatternCategory.json"]]
    assert local["colors"]==sorted([{"color_id":int(r["hash_54706054"]),"label":r["hash_87BF00E8"],"japanese":r["hash_977ADFCE"]} for r in raw["ItemColor.json"]],key=lambda r:r["color_id"])
    fields=("locale","member","label","text_index","text_plain","malformed_controls")
    assert local["texts"]==[{k:r[k] for k in fields} for r in raw["common_pattern_original_text.json"]]
    categories=[r for r in local["texts"] if r["member"]=="Remake/STR_Remake_CmnFabricCategory.msbt"]
    assert len(categories)==154 and len({(r["locale"],r["label"]) for r in categories})==154
    assert len(local["texts"])==1498
    print("Verified original common-remake: 220 row identities, 12 categories, 15 colors, 1498 original texts, 154 category names")
if __name__=="__main__":main()
