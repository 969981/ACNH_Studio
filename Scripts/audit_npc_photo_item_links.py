#!/usr/bin/env python3
"""Read original special NPC BCSV bytes and audit explicit photo-item links.

Static BromideItemID links do not imply the runtime icon or a preferred portrait
for shared ResName. Do not mutate the catalog or publish thumbnails.
"""
import argparse,hashlib,json,struct,subprocess,tempfile,zlib
from collections import Counter,defaultdict
from contextlib import closing
from pathlib import Path
from catalog_api import Catalog,prepare_database,sha
from audit_catalog_thumbnail_gaps import rows,ITEMS,NPCS
from build_static_preview_evidence import BASELINE,require
from audit_npc_outfit_model_inventory import UPSTREAM
ROM="e10617820db06889e1638499478da0de_NCA/1"
BLOB="93566eb89ac67bbc413670584946e0cbe0561315"
GAPS={"NpcSpCmlB","NpcSpGstB","NpcSpOtgA","NpcSpOtgB","NpcSpPgeB","NpcSpTkk"}
# Independently read original ItemParam rows and archive blobs at UPSTREAM.
PHOTO_ARCHIVES={
    377:("NpcSpCml","a44f72ef157c87b69a743098ddda6aca64c3242e",38576),
    378:("NpcSpTkkA","5839aea458d9392bb3da419688a5e27ee8f98274",28511),
    415:("NpcSpGst","733c1f277f5a81bcdc372fa3a50109ed78b6169d",31030),
    416:("NpcSpOtg","39db806f3e2ff64b39cc7258bbf69cefa2b03b33",32588),
    423:("NpcSpTkkB","6c42deb3b1bb75bc286355ee6d6c4279a3e06ce3",31982),
    14611:("NpcSpPge","692eaa85a4b26ab00cd2060c420c6e99b8c57284",31350),
}

def parse(raw):
    require(len(raw)==15372,"BCSV byte scope")
    count,stride,ncols=struct.unpack_from("<IIH",raw)
    require((count,stride,ncols)==(74,204,31) and raw[12:16]==b"VSCB","BCSV header")
    fields=dict(struct.unpack_from("<II",raw,28+i*8) for i in range(ncols))
    for name,typ,off,crc in (("BromideItemID","s16",36,0x71BF253B),("Label","string8",120,0x2F1B930D),("ResName","string64",132,0x48EF0398)):
        require(zlib.crc32((name+" "+typ).encode())&0xffffffff==crc and fields[crc]==off,"field identity")
    start=28+ncols*8;require(start+count*stride==len(raw),"row bounds")
    result=[]
    for i in range(count):
        off=start+i*stride;row=raw[off:off+stride]
        label=row[120:128].split(b"\0",1)[0].decode("ascii")
        res=row[132:196].split(b"\0",1)[0].decode("ascii")
        require(bool(label) and bool(res),"empty identity")
        result.append({"source_table":"SpNpcParam","source_index":i,"res_name":res,"label":label,"label_hex":row[120:128].hex(),"bromide_item_id":struct.unpack_from("<h",row,36)[0],"source_row_sha256":hashlib.sha256(row).hexdigest()})
    require(len({r["label"] for r in result})==74 and len({r["res_name"] for r in result})==72,"identity partition")
    return result

def main():
    p=argparse.ArgumentParser();p.add_argument("--upstream",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream")
    path=ROM+"/Bcsv/SpNpcParam.bcsv";raw=git("show",UPSTREAM+":"+path)
    require(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==BLOB,"original blob")
    allrows=parse(raw);gaprows=[r for r in allrows if r["res_name"] in GAPS]
    require(len(gaprows)==7 and {r["label"] for r in gaprows}=={"cmlB","gstB","otg","otgB","pgeB","tkkA","tkkB"},"gap scope")
    archives={}
    for item,(name,blob,size) in PHOTO_ARCHIVES.items():
        stem="Layout_NpcBromide_"+name
        archive_path=ROM+"/Model/"+stem+".Nin_NX_NVN.zs"
        payload=git("show",UPSTREAM+":"+archive_path)
        require(len(payload)==size and payload[:4]==bytes.fromhex("28b52ffd"),"archive size or compression")
        require(hashlib.sha1(b"blob "+str(len(payload)).encode()+b"\\0"+payload).hexdigest()==blob,"photo archive blob")
        archives[item]={"path":archive_path,"git_blob":blob,"sha256":hashlib.sha256(payload).hexdigest(),"bytes":size,"res_name":stem}
    with tempfile.TemporaryDirectory() as td:
        dbpath=prepare_database(Path(td));require(sha(dbpath)==BASELINE,"catalog source")
        with closing(Catalog(dbpath).connect()) as db:
            mapped={r["res_name"] for r in rows(db,NPCS)}
            identities={r["res_name"] for r in rows(db,"SELECT res_name FROM npc_npc_identity")}
            require(identities-mapped==GAPS,"current missing NPC partition")
            thumbs={r["item_id"]:r for r in rows(db,ITEMS)}
            for r in gaprows:
                item=r["bromide_item_id"]
                metadata=rows(db,"SELECT m.item_id,m.internal_name,m.base_kind,m.name_CNzh,n.ResName FROM item_metadata m JOIN native_item_fields n USING(item_id) WHERE m.item_id=?",(item,))
                require(len(metadata)==1,"photo item not unique")
                require(metadata[0]["ResName"]==archives[item]["res_name"],"original ItemParam photo archive link")
                r["photo_item"]=metadata[0];r["baseline_item_thumbnail"]=thumbs.get(item)
                r["original_photo_archive"]=archives[item]
                r["photo_item_peers"]=[{"source_index":q["source_index"],"label":q["label"],"res_name":q["res_name"]} for q in allrows if q["bromide_item_id"]==item and q["source_index"]!=r["source_index"]]
                r["source_identity_verified"]=True;r["native_icon_verified"]=False;r["runtime_verified"]=False
        require(sha(dbpath)==BASELINE,"source changed")
    result={"schema":"acnh-npc-photo-item-link-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"source_git_blob":BLOB,"source_bcsv_sha256":hashlib.sha256(raw).hexdigest(),"special_source_rows":74,"unique_labels":74,"unique_res_names":72,"gap_identities":6,"gap_source_rows":7,"distinct_photo_items":len({r["bromide_item_id"] for r in gaprows}),"original_archives_verified":len(archives),"baseline_photo_thumbnails":sum(r["baseline_item_thumbnail"] is not None for r in gaprows),"records":gaprows,"native_icon_verified":False,"runtime_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("NPC_PHOTO_ITEM_LINK",json.dumps(result,ensure_ascii=True))
if __name__=="__main__":main()
