#!/usr/bin/env python3
"""Validate the native hybrid candidate against original Rust and Python LIKE queries."""
from collections import Counter
from contextlib import closing
import json,os,random,statistics,subprocess,tempfile
from pathlib import Path
from catalog_api import Catalog,prepare_database,sha,RELEASE,LOCALES
from benchmark_catalog_fts import ids
from benchmark_catalog_queries import require

ROOT=Path(__file__).resolve().parents[1]
def run(exe,db,mode,requests):
    payload="".join(json.dumps(r,ensure_ascii=False)+"\n" for r in requests)
    p=subprocess.run([str(exe),str(db),str(RELEASE/"static-release-manifest.json"),mode],input=payload,encoding="utf-8",capture_output=True,check=True,timeout=600)
    output=[json.loads(line) for line in p.stdout.splitlines()]
    require(len(output)==len(requests),"response count")
    report=json.loads(p.stderr.strip().splitlines()[-1]) if mode=="--hybrid-batch" else None
    return output,report
def main():
    exe=ROOT/"crates/catalog-core/target/release"/("acnh-catalog-core.exe" if os.name=="nt" else "acnh-catalog-core")
    with tempfile.TemporaryDirectory() as td:
        db=prepare_database(Path(td));digest=sha(db);base=Catalog(db);rng=random.Random(303)
        terms=[("CNzh","伞"),("CNzh","家具"),("CNzh","收纳箱"),("TWzh","傘"),("JPja","イス"),("JPja","テーブル"),("KRko","가구"),("USen","chair"),("USen","CHAIR"),("USen","a"),("USen","ch"),("CNzh","Ftr"),("CNzh","14735"),("CNzh","014735"),("CNzh","1"),("CNzh","10"),("CNzh","%"),("CNzh","_"),("CNzh","\\"),("CNzh",'a"b'),("CNzh","foo OR bar"),("EUfr","É"),("CNzh","not-a-real-item-987xyz"),("CNzh","")]
        with closing(base.connect()) as con:
            kind=con.execute("SELECT base_kind FROM item_metadata WHERE base_kind IS NOT NULL GROUP BY base_kind ORDER BY count(*) DESC,base_kind LIMIT 1").fetchone()[0]
            samples=set(terms)
            for locale in LOCALES:
                names=[r[0] for r in con.execute("SELECT name FROM item_name WHERE locale=? AND length(name)>=3 ORDER BY item_id",(locale,))]
                for name in rng.sample(names,min(8,len(names))):
                    for n in (1,2,3):
                        start=rng.randrange(len(name)-n+1);term=name[start:start+n].strip()
                        if term:samples.add((locale,term))
        full=[{"route":"/research/ids","query":{"locale":l,"q":q}} for l,q in sorted(samples)]
        cases=[{"route":"/v1/items","query":{"locale":l,"q":q}} for l,q in terms]
        cases.extend([{"route":"/v1/items","query":{"locale":"USen","q":"a","kind":kind}},{"route":"/v1/items","query":{"locale":"USen","q":"a","offset":1000}},{"route":"/v1/items","query":{"q":"Ftr","offset":1000}},{"route":"/v1/items","query":{"q":"家具","limit":1,"offset":1}}])
        repeats=7
        baseline,_=run(exe,db,"--timed-batch",cases*repeats)
        output,report=run(exe,db,"--hybrid-batch",full+cases*repeats)
        for req,res in zip(full,output):
            q=req["query"];expected=ids(base,q["q"],q["locale"],"",False)
            require(res["ok"] and res["result"]==expected,"complete ID parity "+repr(q))
        results=[];plans=Counter()
        for i,req in enumerate(cases):
            q=req["query"];expected=base.query(req["route"],{k:[str(v)] for k,v in q.items()})
            bt=[];ct=[];routes=set()
            for j in range(repeats):
                idx=j*len(cases)+i;old=baseline[idx];new=output[len(full)+idx]
                require(old["ok"] and new["ok"] and old["result"]==expected and new["result"]==expected,"page parity "+repr(q))
                bt.append(old["elapsed_us"]/1000);ct.append(new["elapsed_us"]/1000);routes.add(new["plan"])
            require(len(routes)==1,"unstable dispatch")
            plan=routes.pop();plans[plan]+=1
            b,c=statistics.median(bt),statistics.median(ct)
            results.append({"query":q,"plan":plan,"baseline_ms":round(b,3),"hybrid_ms":round(c,3),"speedup":round(b/max(c,.001),3)})
        require(sha(db)==digest,"accepted database changed")
        require(plans["short_grams"]>0 and plans["fts5_trigram"]>0 and plans["like_ascii_single"]>0,"missing dispatch coverage")
        out={"schema":"catalog-native-hybrid-parity-v1","index":report,"full_id_sets":len(full),"page_checks":len(cases)*repeats,"plans":dict(plans),"results":results,
             "scope":"release Rust CLI, in-memory index, query timing excludes index build; no Tauri activation"}
        path=ROOT/"benchmark/native-hybrid.json";path.parent.mkdir(exist_ok=True);path.write_text(json.dumps(out,ensure_ascii=False,indent=2)+"\n","utf-8")
        print(json.dumps(out,ensure_ascii=True))
if __name__=="__main__":main()
