#!/usr/bin/env python3
"""Experimental FTS5 trigram sidecar, with unchanged LIKE semantics and exact parity checks."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import random
import sqlite3
import tempfile
import time
from catalog_api import Catalog,prepare_database,sha,LOCALES,FILTER,COUNT,PAGE,QueryError
from benchmark_catalog_queries import encode,require,run_query,stats

CANDIDATES="""candidates AS MATERIALIZED (
 SELECT CAST(item_id AS INTEGER) AS item_id FROM search_index.fts_names
 WHERE fts_names MATCH ? AND locale IN (?, '_internal')
 UNION SELECT item_id FROM item_metadata WHERE item_id=? AND CAST(item_id AS TEXT)=?
)"""
PREFILTER="FROM item_metadata m JOIN candidates AS hit ON hit.item_id=m.item_id"
FTS_FILTER=FILTER.replace("FROM item_metadata m",PREFILTER,1)
FTS_COUNT="WITH "+CANDIDATES+" SELECT count(*) "+FTS_FILTER
FTS_PAGE=PAGE.replace("WITH selected AS (","WITH "+CANDIDATES+", selected AS (",1).replace("FROM item_metadata m",PREFILTER,1)

def eligible(term):
    return len(term)>=3 and "\x00" not in term
def phrase(term):
    return '"'+term.replace('"','""')+'"'
def escaped(term):
    return "%"+term.replace("\\","\\\\").replace("%","\\%").replace("_","\\_")+"%"
def bind(term,locale,kind):
    return (locale,term,escaped(term),escaped(term),term,kind,kind)
def fts_bind(term,locale,kind):
    return (phrase(term),locale,term,term,*bind(term,locale,kind))

def build(source,dest):
    start=time.perf_counter()
    with closing(sqlite3.connect(dest.resolve().as_uri()+"?mode=rwc",uri=True)) as db:
        db.execute("ATTACH DATABASE ? AS source",(source.as_uri()+"?mode=ro",))
        # The only indexed text is the literal internal or localized name; locale and ID are payload.
        db.execute("CREATE VIRTUAL TABLE fts_names USING fts5(item_id UNINDEXED,locale UNINDEXED,name,tokenize='trigram')")
        db.execute("INSERT INTO fts_names SELECT item_id,'_internal',internal_name FROM source.item_metadata WHERE internal_name IS NOT NULL")
        db.execute("INSERT INTO fts_names SELECT item_id,locale,name FROM source.item_name WHERE name IS NOT NULL")
        expected=db.execute("SELECT (SELECT count(*) FROM source.item_metadata WHERE internal_name IS NOT NULL)+(SELECT count(*) FROM source.item_name WHERE name IS NOT NULL)").fetchone()[0]
        actual=db.execute("SELECT count(*) FROM fts_names").fetchone()[0]
        require(expected==actual,"index row count mismatch")
        require(not db.execute("SELECT 1 FROM fts_names WHERE instr(name,char(0))>0 LIMIT 1").fetchone(),"embedded NUL in indexed text; review tokenizer semantics")
        db.execute("INSERT INTO fts_names(fts_names) VALUES('optimize')")
        db.execute("INSERT INTO fts_names(fts_names) VALUES('integrity-check')")
        require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok","sidecar integrity")
        db.commit()
    return {"indexed_rows":actual,"build_ms":round((time.perf_counter()-start)*1000,2),"bytes":dest.stat().st_size,"sha256":sha(dest)}

class SearchCatalog(Catalog):
    def __init__(self,path,index):
        super().__init__(path)
        require(self.page_first,"expected accepted page-first snapshot")
        self.index=index.resolve(strict=True)
    def connect(self):
        db=super().connect()
        try:db.execute("ATTACH DATABASE ? AS search_index",(self.index.as_uri()+"?mode=ro",))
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
        if not eligible(term):
            return super().query(path,params)
        args=fts_bind(term,locale,kind)
        with closing(self.connect()) as db:
            total=db.execute(FTS_COUNT,args).fetchone()[0]
            items=self.rows(db,FTS_PAGE,(*args,limit,offset))
        return {"total":total,"limit":limit,"offset":offset,"items":items}

def ids(catalog,term,locale,kind,use_fts):
    with closing(catalog.connect()) as db:
        if use_fts and eligible(term):
            sql="WITH "+CANDIDATES+" SELECT m.item_id "+FTS_FILTER+" ORDER BY m.item_id"
            args=fts_bind(term,locale,kind)
        else:
            sql="SELECT m.item_id "+FILTER+" ORDER BY m.item_id"
            args=bind(term,locale,kind)
        return [row[0] for row in db.execute(sql,args)]

def main():
    p=argparse.ArgumentParser();p.add_argument("--output",type=Path,required=True);p.add_argument("--repeat",type=int,default=7);a=p.parse_args()
    require(3<=a.repeat<=20,"invalid repeat")
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td);source=prepare_database(tmp/"source");original=sha(source)
        index=tmp/"search.sqlite3"
        index_report=build(source,index)
        base=Catalog(source);candidate=SearchCatalog(source,index)
        require(base.page_first,"baseline must be page-first")
        rng=random.Random(303)
        with closing(base.connect()) as db:
            kind=db.execute("SELECT base_kind FROM item_metadata WHERE base_kind IS NOT NULL GROUP BY base_kind ORDER BY count(*) DESC,base_kind LIMIT 1").fetchone()[0]
            sampled=[]
            for locale in LOCALES:
                names=[r[0] for r in db.execute("SELECT name FROM item_name WHERE locale=? AND length(name)>=3 ORDER BY item_id",(locale,))]
                for name in rng.sample(names,min(12,len(names))):
                    n=min(len(name),rng.randint(3,6));start=rng.randint(0,len(name)-n)
                    term=name[start:start+n].strip()
                    if eligible(term):sampled.append((term,locale,""))
            names=[r[0] for r in db.execute("SELECT internal_name FROM item_metadata WHERE length(internal_name)>=3 ORDER BY item_id")]
            for name in rng.sample(names,min(20,len(names))):
                sampled.append((name[:5],"CNzh",""))
        cases=[
          ("empty",{}),("one_han",{"q":"伞"}),("two_han",{"q":"家具"}),("three_han",{"q":"收纳箱"}),
          ("english",{"q":"chair","locale":"USen"}),("english_upper",{"q":"CHAIR","locale":"USen"}),
          ("japanese_two",{"q":"イス","locale":"JPja"}),("japanese_three",{"q":"テーブル","locale":"JPja"}),
          ("korean",{"q":"테이블","locale":"KRko"}),("numeric",{"q":"14735"}),("numeric_prefix",{"q":"014735"}),
          ("stem",{"q":"Ftr"}),("literal_wildcard",{"q":"%_\\"}),("quote",{"q":'a"b'}),
          ("fts_operator",{"q":"foo OR bar"}),("missing",{"q":"not-a-real-item-987xyz"}),
          ("kind_and_term",{"q":"chair","locale":"USen","kind":kind}),("deep_page",{"q":"Ftr","offset":1000})]
        # Full ordered ID-set parity, including rows beyond the first API page.
        terms=set(sampled)
        terms.update((params.get("q",""),params.get("locale","CNzh"),params.get("kind","")) for _,params in cases)
        matches=0
        for term,locale,k in sorted(terms):
            old=ids(base,term,locale,k,False);new=ids(candidate,term,locale,k,True)
            require(old==new,"full result set mismatch "+repr((term,locale,k)))
            matches+=len(old)
        results=[]
        for label,params in cases:
            expected=encode(run_query(base,"/v1/items",params)[0])
            require(encode(run_query(candidate,"/v1/items",params)[0])==expected,"page mismatch "+label)
            bt=[];ct=[]
            for i in range(a.repeat):
                for cat,times in ((base,bt),(candidate,ct)) if i%2==0 else ((candidate,ct),(base,bt)):
                    response,elapsed=run_query(cat,"/v1/items",params)
                    require(encode(response)==expected,"response drift "+label);times.append(elapsed)
            bs,cs=stats(bt),stats(ct)
            results.append({"name":label,"params":params,"fts_used":eligible(params.get("q","").strip()),
                            "baseline":bs,"candidate":cs,"speedup":round(bs["median_ms"]/max(cs["median_ms"],.001),3)})
        require(sha(source)==original,"release database changed")
        require(sha(index)==index_report["sha256"],"sidecar changed after build")
        report={"schema":"acnh-catalog-fts-trigram-v1","sqlite_version":sqlite3.sqlite_version,"source_sha256":original,
          "index":index_report,"full_id_set_checks":len(terms),"full_id_set_rows":matches,"page_checks":len(cases)*(2*a.repeat+1),
          "results":results,"scope":"experimental read-only sidecar; short terms use LIKE; not a production search index"}
        a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n","utf-8")
        print(json.dumps(report,ensure_ascii=True))
if __name__=="__main__":main()
