#!/usr/bin/env python3
"""Benchmark page-first query rewriting without changing the accepted database."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import tempfile
from catalog_api import Catalog,prepare_database,sha,LOCALES,QueryError
from benchmark_catalog_queries import encode,require,run_query,stats

FILTER=r"""FROM item_metadata m LEFT JOIN item_name l ON l.item_id=m.item_id AND l.locale=?
WHERE (?='' OR m.internal_name LIKE ? ESCAPE '\' OR l.name LIKE ? ESCAPE '\' OR CAST(m.item_id AS TEXT)=?)
AND (?='' OR m.base_kind=?)"""
COUNT="SELECT count(*) "+FILTER
PAGE="""WITH selected AS (
SELECT m.item_id,m.internal_name,m.original_kind,m.base_kind,m.kind_zh,l.name,l.status AS name_status,
m.width_tiles,m.depth_or_height_tiles """+FILTER+"""
ORDER BY m.item_id LIMIT ? OFFSET ?
)
SELECT s.*,c.policy,p.max_stack_candidate,p.quantity_model
FROM selected s JOIN cap_item_capability p USING(item_id)
JOIN cap_item_delivery_policy c USING(item_id)
ORDER BY s.item_id"""

class PageFirstCatalog(Catalog):
    def query(self,path,params):
        if path!="/v1/items":return super().query(path,params)
        allowed={"locale","q","limit","offset","kind"}
        if set(params)-allowed or any(len(v)!=1 for v in params.values()):raise QueryError("invalid parameters")
        def param(k,d=""):return params.get(k,[d])[0]
        locale=param("locale","CNzh")
        if locale not in LOCALES:raise QueryError("unsupported locale")
        q=param("q").strip();kind=param("kind")
        if len(q)>128 or len(kind)>128:raise QueryError("query too long")
        try:limit,offset=int(param("limit","50")),int(param("offset","0"))
        except ValueError:raise QueryError("invalid pagination")
        if not 1<=limit<=200 or not 0<=offset<=1000000:raise QueryError("pagination out of range")
        pattern="%"+q.replace("\\","\\\\").replace("%","\\%").replace("_","\\_")+"%"
        args=(locale,q,pattern,pattern,q,kind,kind)
        with closing(self.connect()) as db:
            total=db.execute(COUNT,args).fetchone()[0]
            items=self.rows(db,PAGE,(*args,limit,offset))
        return {"total":total,"limit":limit,"offset":offset,"items":items}

def main():
    p=argparse.ArgumentParser();p.add_argument("--output",type=Path,required=True);p.add_argument("--repeat",type=int,default=7);a=p.parse_args()
    require(3<=a.repeat<=30,"invalid repeat")
    with tempfile.TemporaryDirectory() as td:
        path=prepare_database(Path(td));original=sha(path)
        baseline=Catalog(path,page_first=False);candidate=Catalog(path)
        with closing(baseline.connect()) as db:
            # The rewrite is valid only if the capability join is total and one-to-one.
            for table in ("unified_item","cap_item_capability","cap_item_delivery_policy"):
                n,d=db.execute(f"SELECT count(*),count(DISTINCT item_id) FROM {table}").fetchone()
                require(n==d==11178,"non-bijective join: "+table)
                require(not db.execute(f"SELECT item_id FROM item_metadata EXCEPT SELECT item_id FROM {table}").fetchone(),"missing item: "+table)
            require(not db.execute("""SELECT u.item_id FROM unified_item u JOIN cap_item_capability p USING(item_id)
              JOIN cap_item_delivery_policy c USING(item_id)
              WHERE u.policy IS NOT c.policy OR u.max_stack_candidate IS NOT p.max_stack_candidate OR u.quantity_model IS NOT p.quantity_model""").fetchone(),"projection mismatch")
            kind=db.execute("SELECT base_kind FROM item_metadata WHERE base_kind IS NOT NULL GROUP BY base_kind ORDER BY count(*) DESC,base_kind LIMIT 1").fetchone()[0]
            plan_args=("CNzh","","%%","%%","","","")
            plans={"count":[r[3] for r in db.execute("EXPLAIN QUERY PLAN "+COUNT,plan_args)],
                   "page":[r[3] for r in db.execute("EXPLAIN QUERY PLAN "+PAGE,(*plan_args,50,0))]}
        cases=[("first_page",{}),("middle_page",{"offset":5000}),("last_page",{"offset":11150}),
               ("chinese_search",{"q":"伞"}),("english_search",{"q":"chair","locale":"USen"}),
               ("japanese_search",{"q":"イス","locale":"JPja"}),("numeric_search",{"q":"14735"}),
               ("literal_wildcard",{"q":"%_\\"}),("missing",{"q":"not-a-real-item-987xyz"}),
               ("kind",{"kind":kind}),("kind_and_search",{"kind":kind,"q":"a"}),("max_page",{"limit":200}),
               ("beyond_end",{"offset":1000000})]
        cases += [("locale_"+l,{"locale":l,"limit":20}) for l in LOCALES]
        results=[]
        for name,params in cases:
            expected=encode(run_query(baseline,"/v1/items",params)[0])
            require(encode(run_query(candidate,"/v1/items",params)[0])==expected,"warmup mismatch "+name)
            bt=[];ct=[]
            for i in range(a.repeat):
                for cat,times in ((baseline,bt),(candidate,ct)) if i%2==0 else ((candidate,ct),(baseline,bt)):
                    data,elapsed=run_query(cat,"/v1/items",params)
                    require(encode(data)==expected,"response mismatch "+name);times.append(elapsed)
            bs,cs=stats(bt),stats(ct)
            results.append({"name":name,"params":params,"baseline":bs,"candidate":cs,"speedup":round(bs["median_ms"]/max(cs["median_ms"],.001),3)})
        # Exhaust the unfiltered item list, not merely a sample of pages.
        for offset in range(0,11178,200):
            params={"limit":["200"],"offset":[str(offset)]}
            require(encode(baseline.query("/v1/items",params))==encode(candidate.query("/v1/items",params)),"full scan page mismatch "+str(offset))
        require(sha(path)==original,"source database changed")
        report={"schema":"acnh-catalog-page-first-v1","source_sha256":original,"cases":len(cases),
                "exact_response_checks":len(cases)*(a.repeat*2+1)+56,"complete_unfiltered_items":11178,
                "plans":plans,"results":results,"scope":"reference Python query only; no changes to production API or database"}
        a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n","utf-8")
        print(json.dumps(report,ensure_ascii=True))
if __name__=="__main__":main()
