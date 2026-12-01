"""Cross-check Rust and Python against the same verified V1.3 database."""
import json, os, subprocess, tempfile
from pathlib import Path
from catalog_api import Catalog, prepare_database, RELEASE, LOCALES

def main():
    root=Path(__file__).resolve().parents[1]
    exe=root/"crates/catalog-core/target/debug"/("acnh-catalog-core.exe" if os.name=="nt" else "acnh-catalog-core")
    with tempfile.TemporaryDirectory() as tmp:
        db=prepare_database(Path(tmp))
        cat=Catalog(db)
        manifest=RELEASE/"static-release-manifest.json"
        cases=[("/v1/catalog",{}),("/v1/items",{"limit":7}),("/v1/items",{"limit":7,"offset":7}),("/v1/items",{"q":"14735"}),("/v1/items/14735",{}),("/v1/items",{"q":"%'_\\","limit":3}),("/v1/npcs",{"limit":5}),("/v1/recipes",{"limit":5})]
        for locale in LOCALES:
            cases.append(("/v1/items",{"locale":locale,"limit":3}))
        npc=cat.query("/v1/npcs",{"limit":["1"]})["items"][0]["res_name"]
        recipe=cat.query("/v1/recipes",{"limit":["1"]})["items"][0]["recipe_id"]
        cases.extend([("/v1/npcs/"+npc,{}),("/v1/recipes/"+str(recipe),{})])
        for path,q in cases:
            py=cat.query(path,{k:[str(v)] for k,v in q.items()})
            rs=json.loads(subprocess.check_output([str(exe),str(db),str(manifest),path,json.dumps(q)],encoding="utf-8"))
            if py!=rs:raise AssertionError("query parity failed: "+path+" "+repr(q))
        print(json.dumps({"schema":"catalog-query-parity-v1","cases":len(cases),"passed":len(cases)}))
if __name__=="__main__":main()
