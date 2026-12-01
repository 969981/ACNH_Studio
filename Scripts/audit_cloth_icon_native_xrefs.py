#!/usr/bin/env python3
"""Audit original ELF string families, including bare and embedded clothing names."""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import re

EXPECTED="83970061788f10049e2e60d687571b8dc87e5014521889ac4611a7f6b9c6e180"
FAMILIES=("FtrIcon","ClosetIcon")
TOKENS=("FtrIcon","ClosetIcon","GardeningIcon","DIYRecipeIcon")
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--upstream",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    helper=a.upstream/"Scripts/acnh303_r64_ui_elf_refs.py"
    spec=importlib.util.spec_from_file_location("original_r64",helper)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    b=(a.upstream/mod.ELF).read_bytes()
    if hashlib.sha256(b).hexdigest()!=EXPECTED:raise ValueError("original ELF identity mismatch")
    segments=mod.decode_elf(b)
    found={};evidence=[]
    for seg in segments:
        if seg["flags"]&1:continue
        start=seg["file_offset"];end=start+seg["size"]
        for token in TOKENS:
            needle=token.encode("ascii");pos=start
            while True:
                at=b.find(needle,pos,end)
                if at<0:break
                pos=at+len(needle)
                lo=at;hi=at+len(needle)
                while lo>start and at-lo<512 and 32<=b[lo-1]<=126:lo-=1
                while hi<end and hi-at<512 and 32<=b[hi]<=126:hi+=1
                if hi>=end or b[hi]!=0:continue
                raw=b[lo:hi]
                if len(raw)>512 or (lo>start and 32<=b[lo-1]<=126):continue
                literal=raw.decode("ascii")
                for kind,off in (("string_start",lo),("token_start",at)):
                    if kind=="token_start" and at==lo:continue
                    va=seg["va"]+off-start
                    label=f"{token}:{kind}:{va:#x}"
                    found[label]=[{"virtual_address":va}]
                    evidence.append({"label":label,"token":token,"kind":kind,"literal":literal,
                                     "file_offset":off,"virtual_address":hex(va),
                                     "bare_exact":literal==token})
    # Also scan all exact token+NUL matches, even suffixes preceded by printable text.
    for token in TOKENS:
        exact=mod.hits(b,segments,token)
        for x in exact:
            label=f"{token}:nul_exact:{x['virtual_address']:#x}"
            found[label]=[x]
            evidence.append({"label":label,"token":token,"kind":"nul_exact","literal":token,
                             "file_offset":x["file_offset"],"virtual_address":hex(x["virtual_address"]),
                             "bare_exact":None})
    refs,counts=mod.direct_refs(b,segments,found)
    for row in evidence:
        row["adjacent_adrp_refs"]=counts[row["label"]]
        row["references"]=refs[row["label"]]
    stats={}
    for token in TOKENS:
        group=[r for r in evidence if r["token"]==token]
        stats[token]={"unique_literal_addresses":len({r["virtual_address"] for r in group}),
                      "unique_referenced_pcs_in_samples":len({x["code_va"] for r in group for x in r["references"]}),
                      "bare_nul_matches":sum(r["kind"]=="nul_exact" for r in group),
                      "full_string_samples":[r["literal"] for r in group if r["kind"]=="string_start"][:20]}
    if not any(r["token"]=="GardeningIcon" and any(x["code_va"]=="0x19f754c" for x in r["references"]) for r in evidence):
        raise ValueError("GardeningIcon positive control missing")
    if not any(r["token"]=="DIYRecipeIcon" and any(x["code_va"]=="0x19f6d6c" for x in r["references"]) for r in evidence):
        raise ValueError("DIYRecipeIcon positive control missing")
    out={"schema":"acnh-cloth-icon-native-xrefs-v1","elf_sha256":EXPECTED,
         "summary":stats,"records":evidence,"native_loader_verified":False,"runtime_verified":False,
         "scope":"Static original ELF literal and adjacent ARM64 xrefs, not actual UI texture loads. Interior address matches are not string-start matches."}
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(out,indent=2,ensure_ascii=False)+"\n","utf-8")
    print(json.dumps({k:v for k,v in out.items() if k!="records"},ensure_ascii=True))
if __name__=="__main__":main()
