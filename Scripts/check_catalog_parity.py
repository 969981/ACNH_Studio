"""Cross-check Rust and Python against the same verified V1.3 database."""
import json, os, subprocess, tempfile, time
from pathlib import Path
from catalog_api import Catalog, prepare_database, RELEASE, LOCALES

def main():
    root=Path(__file__).resolve().parents[1]
    exe=root/"crates/catalog-core/target/debug"/("acnh-catalog-core.exe" if os.name=="nt" else "acnh-catalog-core")
    with tempfile.TemporaryDirectory() as tmp:
        db=prepare_database(Path(tmp))
        cat=Catalog(db)
        reference=Catalog(db,page_first=False)
        manifest=RELEASE/"static-release-manifest.json"
        cases=[("/v1/catalog",{}),("/v1/items",{"limit":7}),("/v1/items",{"limit":7,"offset":7}),("/v1/items",{"q":"14735"}),("/v1/items/14735",{}),("/v1/items",{"q":"%'_\\","limit":3}),("/v1/npcs",{"limit":5}),("/v1/recipes",{"limit":5})]
        for locale in LOCALES:
            cases.append(("/v1/items",{"locale":locale,"limit":3}))
        npc=cat.query("/v1/npcs",{"limit":["1"]})["items"][0]["res_name"]
        recipe=cat.query("/v1/recipes",{"limit":["1"]})["items"][0]["recipe_id"]
        cases.extend([("/v1/npcs/"+npc,{}),("/v1/recipes/"+str(recipe),{})])
        cases.extend([("/v1/items",{"q":"伞","locale":"CNzh","limit":20}),
                      ("/v1/items",{"q":"不存在的测试道具","limit":10}),
                      ("/v1/items",{"offset":1000000,"limit":10}),
                      ("/v1/npcs",{"q":"a","limit":5,"offset":2}),
                      ("/v1/recipes",{"locale":"JPja","limit":5,"offset":5})])
        cases.extend(("/v1/items",{"limit":200,"offset":offset}) for offset in range(0,11178,200))
        cases.extend([("/v1/items",{"q":"chair","locale":"USen"}),("/v1/items",{"kind":"Ftr","q":"a"}),("/v1/items",{"q":"イス","locale":"JPja"})])
        invalid=[("/v1/items",{"limit":0}),("/v1/items",{"locale":"invalid"}),("/v1/items/99999999",{}),("/v1/npcs/nonexistent-test-npc",{}),("/v1/items",{"kind":"x"*129})]
        requests=cases+invalid
        payload="".join(json.dumps({"route":path,"query":q},ensure_ascii=False)+"\n" for path,q in requests)
        start=time.perf_counter()
        result=subprocess.run([str(exe),str(db),str(manifest),"--batch"],input=payload,encoding="utf-8",capture_output=True,check=True,timeout=180)
        rust_ms=(time.perf_counter()-start)*1000
        output=[json.loads(line) for line in result.stdout.splitlines()]
        assert len(output)==len(requests),"batch response count"
        def diff(a,b,path="$"):
            if isinstance(a,dict) and isinstance(b,dict):
                for k in sorted(set(a)|set(b)):
                    if k not in a or k not in b:return path+"."+k+" absent"
                    d=diff(a[k],b[k],path+"."+k)
                    if d:return d
            elif isinstance(a,list) and isinstance(b,list):
                if len(a)!=len(b):return path+" length "+str((len(a),len(b)))
                for i,(x,y) in enumerate(zip(a,b)):
                    d=diff(x,y,path+"["+str(i)+"]")
                    if d:return d
            elif a!=b:return path+": "+repr(a)[:150]+" != "+repr(b)[:150]
        start=time.perf_counter()
        for (path,q),rs in zip(cases,output):
            py=json.loads(json.dumps(cat.query(path,{k:[str(v)] for k,v in q.items()}),ensure_ascii=False))
            if path=="/v1/items":
                old=reference.query(path,{k:[str(v)] for k,v in q.items()})
                if py!=old:raise AssertionError("legacy query mismatch: "+repr(q))
            if not rs["ok"]:raise AssertionError("Rust query failed: "+path+" "+rs["error"])
            d=diff(py,rs["result"])
            if d:raise AssertionError("query parity failed: "+path+" "+repr(q)+" "+d)
        for (path,q),rs in zip(invalid,output[len(cases):]):
            try:cat.query(path,{k:[str(v)] for k,v in q.items()})
            except ValueError:pass
            else:raise AssertionError("Python accepted invalid request")
            assert not rs["ok"],"Rust accepted invalid request"
        py_ms=(time.perf_counter()-start)*1000
        print(json.dumps({"schema":"catalog-query-parity-v3","cases":len(cases),"passed":len(cases),"invalid_cases":len(invalid),"invalid_passed":len(invalid),"rust_batch_ms_including_hash_and_startup":round(rust_ms,2),"python_queries_ms_excluding_hash_and_startup":round(py_ms,2)}))
if __name__=="__main__":main()
