#!/usr/bin/env python3
"""Benchmark exact one-/two-codepoint substring candidates without changing V1.3."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import random
import sqlite3
import tempfile
import time
from catalog_api import Catalog,prepare_database,sha,LOCALES,FILTER,PAGE,QueryError
from benchmark_catalog_queries import encode,require,run_query,stats
from benchmark_catalog_fts import bind,ids,PREFILTER

ASCII_FOLD=str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz")
def normalize(s):return s.translate(ASCII_FOLD)
def eligible(s):return 1<=len(s)<=2 and "\x00" not in s
def grams(s):
    s=normalize(s)
    return set(s)|{s[i:i+2] for i in range(len(s)-1)}
CANDIDATES="""candidates AS MATERIALIZED (
 SELECT item_id FROM short_index.short_grams WHERE gram=? AND locale IN (?, '_internal')
 UNION SELECT item_id FROM item_metadata WHERE item_id=? AND CAST(item_id AS TEXT)=?
)"""
SHORT_FILTER=FILTER.replace("FROM item_metadata m",PREFILTER,1)
SHORT_COUNT="WITH "+CANDIDATES+" SELECT count(*) "+SHORT_FILTER
SHORT_PAGE=PAGE.replace("WITH selected AS (","WITH "+CANDIDATES+", selected AS (",1).replace("FROM item_metadata m",PREFILTER,1)
def short_bind(term,locale,kind):
    return (normalize(term),locale,term,term,*bind(term,locale,kind))

def build(catalog,dest):
    start=time.perf_counter();rows=0
    with closing(catalog.connect()) as source,closing(sqlite3.connect(dest)) as db:
        db.execute("CREATE TABLE short_grams(gram TEXT NOT NULL,locale TEXT NOT NULL,item_id INTEGER NOT NULL,PRIMARY KEY(gram,locale,item_id)) WITHOUT ROWID")
        db.execute("CREATE TABLE provenance(source_sha256 TEXT NOT NULL,normalization TEXT NOT NULL)")
        db.execute("INSERT INTO provenance VALUES(?,?)",(catalog.manifest["sqlite_sha256"],"ascii-fold;unicode-codepoint;1-2"))
        buffer=[]
        for item_id,locale,name in source.execute("""SELECT item_id,'_internal',internal_name FROM item_metadata WHERE internal_name IS NOT NULL
            UNION ALL SELECT item_id,locale,name FROM item_name WHERE name IS NOT NULL"""):
            require("\x00" not in name,"embedded NUL in source")
            rows+=1
            buffer.extend((gram,locale,item_id) for gram in sorted(grams(name)))
            if len(buffer)>=20000:
                db.executemany("INSERT OR IGNORE INTO short_grams VALUES(?,?,?)",buffer);buffer.clear()
        db.executemany("INSERT OR IGNORE INTO short_grams VALUES(?,?,?)",buffer)
        require(rows==158899,"unexpected source name coverage")
        postings=db.execute("SELECT count(*) FROM short_grams").fetchone()[0]
        distinct=db.execute("SELECT count(DISTINCT gram) FROM short_grams").fetchone()[0]
        require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok","index integrity")
        db.commit()
    return {"source_names":rows,"postings":postings,"distinct_grams":distinct,"build_ms":round((time.perf_counter()-start)*1000,2),"bytes":dest.stat().st_size,"sha256":sha(dest)}

class ShortCatalog(Catalog):
    def __init__(self,path,index):
        super().__init__(path)
        require(self.page_first,"expected accepted snapshot")
        self.index=index.resolve(strict=True)
    def connect(self):
        db=super().connect()
        try:db.execute("ATTACH DATABASE ? AS short_index",(self.index.as_uri()+"?mode=ro",))
        except Exception:db.close();raise
        return db
    def query(self,path,params):
        if path!="/v1/items":return super().query(path,params)
        allowed={"locale","q","limit","offset","kind"}
        if set(params)-allowed or any(len(v)!=1 for v in params.values()):raise QueryError("invalid parameters")
        def param(k,d=""):return params.get(k,[d])[0]
        term=param("q").strip();locale=param("locale","CNzh");kind=param("kind")
        if locale not in LOCALES or len(term)>128 or len(kind)>128:raise QueryError("invalid search parameters")
        try:limit,offset=int(param("limit","50")),int(param("offset","0"))
        except ValueError:raise QueryError("invalid pagination")
        if not 1<=limit<=200 or not 0<=offset<=1000000:raise QueryError("pagination out of range")
        if not eligible(term):return super().query(path,params)
        args=short_bind(term,locale,kind)
        with closing(self.connect()) as db:
            total=db.execute(SHORT_COUNT,args).fetchone()[0]
            items=self.rows(db,SHORT_PAGE,(*args,limit,offset))
        return {"total":total,"limit":limit,"offset":offset,"items":items}
    def matching_ids(self,term,locale,kind):
        if not eligible(term):return ids(self,term,locale,kind,False)
        with closing(self.connect()) as db:
            return [r[0] for r in db.execute("WITH "+CANDIDATES+" SELECT m.item_id "+SHORT_FILTER+" ORDER BY m.item_id",short_bind(term,locale,kind))]

def main():
    p=argparse.ArgumentParser();p.add_argument("--output",type=Path,required=True);p.add_argument("--repeat",type=int,default=7);a=p.parse_args()
    require(3<=a.repeat<=20,"invalid repeat")
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td);source=prepare_database(tmp/"source");original=sha(source);base=Catalog(source)
        index=tmp/"short.sqlite3";info=build(base,index);candidate=ShortCatalog(source,index)
        rng=random.Random(303)
        with closing(base.connect()) as db:
            kind=db.execute("SELECT base_kind FROM item_metadata WHERE base_kind IS NOT NULL GROUP BY base_kind ORDER BY count(*) DESC,base_kind LIMIT 1").fetchone()[0]
            sampled=set()
            for locale in LOCALES:
                names=[r[0] for r in db.execute("SELECT name FROM item_name WHERE locale=? AND length(name)>=2 ORDER BY item_id",(locale,))]
                for name in rng.sample(names,min(12,len(names))):
                    for n in (1,2):
                        start=rng.randrange(len(name)-n+1);term=name[start:start+n].strip()
                        if eligible(term):sampled.add((term,locale,""))
        cases=[
          ("empty",{}),("one_han",{"q":"伞"}),("two_han",{"q":"家具"}),
          ("common_han",{"q":"的"}),("traditional",{"q":"傘","locale":"TWzh"}),
          ("japanese_one",{"q":"イ","locale":"JPja"}),("japanese_two",{"q":"イス","locale":"JPja"}),
          ("korean_one",{"q":"가","locale":"KRko"}),("korean_two",{"q":"가구","locale":"KRko"}),
          ("ascii_one",{"q":"a","locale":"USen"}),("ascii_two",{"q":"ch","locale":"USen"}),
          ("ascii_upper",{"q":"CH","locale":"USen"}),("literal_percent",{"q":"%"}),
          ("literal_underscore",{"q":"_"}),("literal_backslash",{"q":"\\"}),("quote",{"q":'"'}),
          ("numeric_one",{"q":"1"}),("numeric_two",{"q":"10"}),("non_ascii_case",{"q":"É","locale":"EUfr"}),
          ("kind_and_term",{"q":"a","locale":"USen","kind":kind}),("deep_page",{"q":"a","locale":"USen","offset":1000}),
          ("long_fallback",{"q":"chair","locale":"USen"})]
        sampled.update((q.get("q",""),q.get("locale","CNzh"),q.get("kind","")) for _,q in cases)
        matched=0
        for term,locale,k in sorted(sampled):
            expected=ids(base,term,locale,k,False);actual=candidate.matching_ids(term,locale,k)
            require(expected==actual,"ordered IDs mismatch "+repr((term,locale,k)));matched+=len(expected)
        results=[]
        for name,q in cases:
            expected=encode(run_query(base,"/v1/items",q)[0]);require(encode(run_query(candidate,"/v1/items",q)[0])==expected,"warmup mismatch "+name)
            bt=[];ct=[]
            for i in range(a.repeat):
                for cat,times in ((base,bt),(candidate,ct)) if i%2==0 else ((candidate,ct),(base,bt)):
                    result,elapsed=run_query(cat,"/v1/items",q);require(encode(result)==expected,"page mismatch "+name);times.append(elapsed)
            bs,cs=stats(bt),stats(ct)
            results.append({"name":name,"params":q,"short_index_used":eligible(q.get("q","").strip()),"baseline":bs,"candidate":cs,"speedup":round(bs["median_ms"]/max(cs["median_ms"],.001),3)})
        require(sha(source)==original,"source changed");require(sha(index)==info["sha256"],"index changed")
        report={"schema":"acnh-catalog-short-grams-v1","source_sha256":original,"sqlite_version":sqlite3.sqlite_version,"index":info,
            "full_id_set_checks":len(sampled),"full_id_set_rows":matched,"page_checks":len(cases)*(2*a.repeat+1),"results":results,
            "scope":"experimental 1-2 codepoint sidecar with literal LIKE recheck; not deployed"}
        a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n","utf-8")
        print(json.dumps(report,ensure_ascii=True))
if __name__=="__main__":main()
