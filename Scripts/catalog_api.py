#!/usr/bin/env python3
"""Read-only catalog query API for the audited ACNH 3.0.3 SQLite V1.3."""
import argparse
from contextlib import closing
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
from urllib.parse import parse_qs, unquote, urlsplit

LOCALES=("CNzh","TWzh","JPja","USen","EUen","KRko","EUde","EUfr","EUes","EUit","EUnl","EUru","USes","USfr")
ROOT=Path(__file__).resolve().parents[1]
RELEASE=ROOT/"derived/studio/3.0.3/final-release"
PAGE_FIRST_SNAPSHOT="dc8920277a6a7b5435afe66800f7e3dedfd711bb597c23921b189f85ab7017cb"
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

class QueryError(ValueError): pass
class NotFound(QueryError): pass

def sha(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):h.update(block)
    return h.hexdigest()

def prepare_database(cache, release=RELEASE):
    import zstandard
    manifest=json.loads((release/"static-release-manifest.json").read_text("utf-8"))
    compressed=release/"unified-v1.3.sqlite3.zst"
    if manifest.get("static_catalog_scope_gate") is not True or sha(compressed)!=manifest["compressed_sqlite_sha256"]:
        raise ValueError("invalid release source")
    cache.mkdir(parents=True,exist_ok=True)
    target=cache/(manifest["sqlite_sha256"]+".sqlite3")
    if not target.exists() or sha(target)!=manifest["sqlite_sha256"]:
        import tempfile,os
        with tempfile.NamedTemporaryFile(dir=cache,delete=False) as dst:
            tmp=Path(dst.name)
        try:
            with compressed.open("rb") as src,tmp.open("wb") as dst:zstandard.ZstdDecompressor().copy_stream(src,dst)
            if sha(tmp)!=manifest["sqlite_sha256"]:raise ValueError("invalid decompressed database")
            os.replace(tmp,target)
        finally:tmp.unlink(missing_ok=True)
    return target

class Catalog:
    def __init__(self, path, manifest_path=RELEASE/"static-release-manifest.json", *, page_first=True):
        self.path=Path(path).resolve(strict=True)
        self.manifest=json.loads(Path(manifest_path).read_text("utf-8"))
        if sha(self.path)!=self.manifest["sqlite_sha256"] or not self.manifest["static_catalog_scope_gate"]:
            raise ValueError("catalog SHA256 mismatch or scope not accepted")
        self.page_first=page_first and self.manifest["sqlite_sha256"]==PAGE_FIRST_SNAPSHOT
    def connect(self):
        db=sqlite3.connect(self.path.as_uri()+"?mode=ro",uri=True)
        db.row_factory=sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        return db
    @staticmethod
    def rows(db,sql,args=()):
        return [dict(x) for x in db.execute(sql,args)]
    def query(self,path,params):
        allowed={"locale","q","limit","offset","kind"}
        if set(params)-allowed or any(len(v)!=1 for v in params.values()):raise QueryError("invalid parameters")
        def param(k,d=""):return params.get(k,[d])[0]
        locale=param("locale","CNzh")
        if locale not in LOCALES:raise QueryError("unsupported locale")
        q=param("q").strip()
        if len(q)>128 or len(param("kind"))>128:raise QueryError("query too long")
        try:limit,offset=int(param("limit","50")),int(param("offset","0"))
        except ValueError:raise QueryError("invalid pagination")
        if not 1<=limit<=200 or not 0<=offset<=1000000:raise QueryError("pagination out of range")
        pattern="%"+q.replace("\\","\\\\").replace("%","\\%").replace("_","\\_")+"%"
        with closing(self.connect()) as db:
            rows=lambda sql,args=():self.rows(db,sql,args)
            def page(sql,args,order):
                count=db.execute("SELECT count(*) FROM ("+sql+")",args).fetchone()[0]
                return {"total":count,"limit":limit,"offset":offset,"items":rows("SELECT * FROM ("+sql+") ORDER BY "+order+" LIMIT ? OFFSET ?",(*args,limit,offset))}
            if path=="/v1/catalog":
                return {"version":"1.3","game_version":"3.0.3","locales":list(LOCALES),
                        "counts":{t:db.execute("SELECT count(*) FROM "+t).fetchone()[0] for t in
                          ("item_metadata","npc_npc_identity","recipe","fresh_image_source","variant_variant_candidate","extra_png_reference")},
                        "scope":{k:self.manifest[k] for k in ("static_catalog_scope_gate","native_composite_icon_gate","geometry_and_rooms_verified","runtime_verified","publication_ready")}}
            if path=="/v1/items":
                if self.page_first:
                    args=(locale,q,pattern,pattern,q,param("kind"),param("kind"))
                    total=db.execute(COUNT,args).fetchone()[0]
                    return {"total":total,"limit":limit,"offset":offset,"items":rows(PAGE,(*args,limit,offset))}
                sql="""SELECT m.item_id,m.internal_name,m.original_kind,m.base_kind,m.kind_zh,l.name,l.status AS name_status,
                       m.width_tiles,m.depth_or_height_tiles,u.policy,u.max_stack_candidate,u.quantity_model
                       FROM item_metadata m JOIN unified_item u USING(item_id)
                       LEFT JOIN item_name l ON l.item_id=m.item_id AND l.locale=?
                       WHERE (?='' OR m.internal_name LIKE ? ESCAPE '\\' OR l.name LIKE ? ESCAPE '\\' OR CAST(m.item_id AS TEXT)=?)
                       AND (?='' OR m.base_kind=?)"""
                return page(sql,(locale,q,pattern,pattern,q,param("kind"),param("kind")),"item_id")
            if path=="/v1/npcs":
                sql="""SELECT n.res_name,l.name,l.status AS name_status,
                       (SELECT count(*) FROM npc_npc_source s WHERE s.res_name=n.res_name) AS source_rows
                       FROM npc_npc_identity n LEFT JOIN npc_npc_locale l ON l.res_name=n.res_name AND l.locale=?
                       WHERE (?='' OR n.res_name LIKE ? ESCAPE '\\' OR l.name LIKE ? ESCAPE '\\')"""
                return page(sql,(locale,q,pattern,pattern),"res_name")
            if path=="/v1/recipes":
                sql="""SELECT r.recipe_id,r.output_item_id,r.material_slot_count,l.name
                       FROM recipe r LEFT JOIN item_name l ON r.output_item_id=l.item_id AND l.locale=?
                       WHERE (?='' OR l.name LIKE ? ESCAPE '\\' OR CAST(r.recipe_id AS TEXT)=?)"""
                return page(sql,(locale,q,pattern,q),"recipe_id")
            if path.startswith("/v1/items/"):
                key=path.removeprefix("/v1/items/")
                if not key.isascii() or not key.isdecimal() or len(key)>10:raise QueryError("invalid item ID")
                item_id=int(key)
                item=rows("SELECT * FROM unified_item WHERE item_id=?",(item_id,))
                if not item:raise NotFound("item not found")
                fields=rows("SELECT original_kind,base_kind,kind_zh,width_tiles,depth_or_height_tiles,flags_json,data_json FROM item_metadata WHERE item_id=?",(item_id,))[0]
                for k in ("flags_json","data_json"):fields[k.removesuffix("_json")]=json.loads(fields.pop(k))
                return {"item":item[0],"metadata":fields,"names":rows("SELECT locale,name,status FROM item_name WHERE item_id=? ORDER BY locale",(item_id,)),
                        "variants":rows("""SELECT v.variant_key,v.body_index,v.fabric_index,i.path,i.sha256,i.kind,i.native_icon_verified
                           FROM variant_variant_candidate v LEFT JOIN variant_display_image i USING(variant_key)
                           WHERE v.item_id=? ORDER BY v.body_index,v.fabric_index,i.path""",(item_id,)),
                        "image_candidates":rows("SELECT path,evidence FROM item_image_candidate WHERE item_id=? ORDER BY path",(item_id,)),
                        "recipes":rows("SELECT recipe_id,material_slot_count FROM recipe WHERE output_item_id=? ORDER BY recipe_id",(item_id,))}
            if path.startswith("/v1/npcs/"):
                key=unquote(path.removeprefix("/v1/npcs/"))
                if not key or len(key)>128 or "/" in key:raise QueryError("invalid NPC key")
                if not rows("SELECT res_name FROM npc_npc_identity WHERE res_name=?",(key,)):raise NotFound("NPC not found")
                sources=rows("SELECT source_table,source_index,npc_type,unique_id,data_json FROM npc_npc_source WHERE res_name=? ORDER BY source_table,source_index",(key,))
                for s in sources:s["data"]=json.loads(s.pop("data_json"))
                return {"res_name":key,"sources":sources,"names":rows("SELECT locale,name,status FROM npc_npc_locale WHERE res_name=? ORDER BY locale",(key,)),
                        "images":rows("SELECT png_path,png_sha256,category,status FROM npc_image_asset WHERE res_name=? ORDER BY category,png_path",(key,))}
            if path.startswith("/v1/recipes/"):
                key=path.removeprefix("/v1/recipes/")
                if not key.isascii() or not key.isdecimal() or len(key)>10:raise QueryError("invalid recipe ID")
                rec=rows("SELECT recipe_id,output_item_id,material_slot_count FROM recipe WHERE recipe_id=?",(int(key),))
                if not rec:raise NotFound("recipe not found")
                return {"recipe":rec[0],"materials":rows("SELECT m.slot,m.item_id,m.quantity,l.name FROM recipe_material m LEFT JOIN item_name l ON l.item_id=m.item_id AND l.locale=? WHERE m.recipe_id=? ORDER BY m.slot",(locale,int(key)))}
            raise NotFound("route not found")

def handler(catalog):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                url=urlsplit(self.path)
                result=catalog.query(url.path,parse_qs(url.query,keep_blank_values=True,max_num_fields=8))
                status=200
            except NotFound as e:status,result=404,{"error":str(e)}
            except ValueError as e:status,result=400,{"error":str(e)}
            except Exception:status,result=500,{"error":"catalog query failed"}
            body=json.dumps(result,ensure_ascii=False,separators=(",",":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type","application/json; charset=utf-8")
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.end_headers()
            self.wfile.write(body)
        def log_message(self,*args):pass
    return Handler

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cache",type=Path,default=Path.home()/".acnh-studio"/"catalog")
    p.add_argument("--port",type=int,default=8765)
    args=p.parse_args()
    catalog=Catalog(prepare_database(args.cache))
    server=ThreadingHTTPServer(("127.0.0.1",args.port),handler(catalog))
    print("Catalog API listening on http://127.0.0.1:"+str(server.server_port),flush=True)
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()
if __name__=="__main__":main()
