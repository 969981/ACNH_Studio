#!/usr/bin/env python3
"""Exercise native cache cold build, warm reopen, and corrupt-cache fallback."""
import json,os,subprocess,tempfile
from pathlib import Path
from catalog_api import Catalog,prepare_database,sha,RELEASE
from benchmark_catalog_queries import require
ROOT=Path(__file__).resolve().parents[1]

def main():
    exe=ROOT/"crates/catalog-core/target/release"/("acnh-catalog-core.exe" if os.name=="nt" else "acnh-catalog-core")
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td);db=prepare_database(tmp/"source");source_sha=sha(db);ref=Catalog(db);cache=tmp/"search"
        terms=["","伞","家具","收纳箱","chair","a","Ftr","14735","%","_","\\",'a"b',"不存在"]
        queries=[{"locale":"CNzh","q":s,"limit":50} for s in terms]+[{"locale":"JPja","q":"イス"},{"locale":"KRko","q":"가구"},{"locale":"USen","q":"chair","offset":20}]
        requests=[{"route":"/v1/items","query":q} for q in queries]
        expected=[ref.query(r["route"],{k:[str(v)] for k,v in r["query"].items()}) for r in requests]
        payload="".join(json.dumps(r,ensure_ascii=False)+"\n" for r in requests)
        def run():
            p=subprocess.run([str(exe),str(db),str(RELEASE/"static-release-manifest.json"),"--hybrid-cache-batch",str(cache)],input=payload,encoding="utf-8",capture_output=True,check=False,timeout=300)
            require(p.returncode==0,"native cache process failed: "+p.stderr+"\n"+p.stdout[-2000:])
            report=json.loads(p.stderr.strip().splitlines()[-1]);rows=[json.loads(s) for s in p.stdout.splitlines()]
            require(len(rows)==len(expected),"response count")
            require(all(r["ok"] and r["result"]==e for r,e in zip(rows,expected)),"cache query parity")
            return report
        cold=run();require(cold["cache_status"]=="built_or_concurrent_publish","cold cache status")
        paths=list(cache.glob("hybrid-v1-*/index.sqlite3"));require(len(paths)==1,"cache generation count")
        index=paths[0];original=sha(index)
        warm=run();require(warm["cache_status"]=="hit" and sha(index)==original,"warm cache must be reused unchanged")
        with index.open("r+b") as f:
            f.seek(4096);old=f.read(1);f.seek(4096);f.write(bytes([old[0]^1]))
        corrupted=sha(index);require(corrupted!=original,"corruption injection")
        fallback=run();require(fallback["cache_status"]=="invalid_cache_memory_fallback" and sha(index)==corrupted,"corrupt cache must not be trusted or overwritten")
        require(sha(db)==source_sha,"released database changed")
        out={"schema":"catalog-native-hybrid-cache-parity-v1","queries_per_stage":len(queries),"checks":len(queries)*3,"cold":cold,"warm":warm,"corrupt_fallback":fallback,"scope":"local cache digest checks; not protection against an attacker who can rewrite both cache and manifest"}
        p=ROOT/"benchmark/native-hybrid-cache.json";p.parent.mkdir(exist_ok=True);p.write_text(json.dumps(out,indent=2)+"\n","utf-8")
        print(json.dumps(out))
if __name__=="__main__":main()
