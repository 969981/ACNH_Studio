import json
from contextlib import closing
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.request import urlopen
from urllib.error import HTTPError
from http.server import ThreadingHTTPServer
from catalog_api import Catalog,prepare_database,handler,QueryError,NotFound

class CatalogTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.catalog=Catalog(prepare_database(Path(cls.tmp.name)))
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def query(self,path,**params):return self.catalog.query(path,{k:[str(v)] for k,v in params.items()})
    def test_counts(self):
        c=self.query("/v1/catalog")
        self.assertEqual(c["counts"],{"item_metadata":11178,"npc_npc_identity":489,"recipe":924,"fresh_image_source":32626,"variant_variant_candidate":13056,"extra_png_reference":56})
        self.assertIsInstance(c["locales"],list)
        self.assertEqual(len(c["locales"]),14)
        self.assertFalse(c["scope"]["runtime_verified"])
        self.assertFalse(c["scope"]["geometry_and_rooms_verified"])
    def test_item_paging(self):
        a=self.query("/v1/items",limit=10)
        b=self.query("/v1/items",limit=10,offset=10)
        self.assertEqual(a["total"],11178)
        self.assertLess(a["items"][-1]["item_id"],b["items"][0]["item_id"])
        self.assertIn(14735,{x["item_id"] for x in self.query("/v1/items",q="14735",limit=200)["items"]})
        for locale in ("CNzh","JPja","USen","TWzh"):
            self.assertEqual(self.query("/v1/items",locale=locale,limit=1)["total"],11178)
    def test_parasol(self):
        item=self.query("/v1/items/14735")
        self.assertEqual(len(item["names"]),14)
        self.assertEqual({v["variant_key"] for v in item["variants"]},{"14735:0:0","14735:1:0"})
        self.assertTrue(all(v["kind"]=="derived_blender_preview" and v["native_icon_verified"]==0 for v in item["variants"]))
    def test_npc_recipe(self):
        n=self.query("/v1/npcs",limit=1)
        self.assertEqual(n["total"],489)
        self.assertLess(n["items"][0]["res_name"],self.query("/v1/npcs",limit=1,offset=1)["items"][0]["res_name"])
        self.assertEqual(len(self.query("/v1/npcs/"+n["items"][0]["res_name"])["names"]),14)
        r=self.query("/v1/recipes",limit=1)
        self.assertEqual(r["total"],924)
        d=self.query("/v1/recipes/"+str(r["items"][0]["recipe_id"]))
        self.assertEqual(len(d["materials"]),d["recipe"]["material_slot_count"])
    def test_invalid(self):
        for p in ({"limit":201},{"offset":-1},{"locale":"XX"},{"q":"x"*129},{"unknown":1},{"kind":"x"*129}):
            with self.assertRaises(QueryError):self.query("/v1/items",**p)
        self.assertEqual(self.query("/v1/items",q="' OR 1=1 --")["total"],0)
        with self.assertRaises(NotFound):self.query("/v1/items/99999999")
        with closing(self.catalog.connect()) as db:
            import sqlite3
            with self.assertRaises(sqlite3.OperationalError):db.execute("DELETE FROM item_metadata")
    def test_http(self):
        server=ThreadingHTTPServer(("127.0.0.1",0),handler(self.catalog))
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        try:
            url="http://127.0.0.1:"+str(server.server_port)
            with urlopen(url+"/v1/items?limit=1",timeout=10) as response:
                self.assertEqual(json.load(response)["total"],11178)
            with self.assertRaises(HTTPError) as ctx:urlopen(url+"/v1/items?limit=0",timeout=10)
            self.assertEqual(ctx.exception.code,400)
        finally:server.shutdown();server.server_close();t.join()
if __name__=="__main__":unittest.main()
