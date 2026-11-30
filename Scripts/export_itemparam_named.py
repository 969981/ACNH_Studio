#!/usr/bin/env python3
"""Export recovered ItemParam names without silently replacing legacy semantic aliases."""
import argparse,csv,hashlib,json,math,sqlite3,struct,zlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
GLOSS={
"AudioPreset":"音频预设","CarpetMaterial":"地毯材质","ClothGroup":"服装组","Color1":"颜色一","Color2":"颜色二","DebugFtrSeries":"调试家具系列","Depth":"深度","DragSE":"拖动音效","FossilSet":"化石组合","Height":"高度","ItemAct":"道具动作","ItemCatalogType":"目录类型","ItemDailyCategory":"日常类别","ItemFrom":"来源类别","ItemGender":"道具性别分类","ItemHHACategory":"快乐家协会类别","ItemHHAPart":"快乐家协会部位","ItemHHASeason":"快乐家协会季节","ItemHHASet":"快乐家协会套装","ItemHHASituation1":"快乐家协会情境一","ItemHHASituation2":"快乐家协会情境二","ItemHHATheme":"快乐家协会主题","ItemHobbyType":"爱好类型","ItemKind":"类别引用","ItemLayout":"布局","ItemLightColor":"灯光颜色","ItemMailAttachCategory":"邮件附件类别","ItemMenu":"菜单","ItemMessageCategory":"消息类别","ItemNpcFtrActionType":"NPC 家具动作类型","ItemNpcFtrWatchType":"NPC 家具观察类型","ItemNpcReactionGenreType":"NPC 反应种类","ItemNpcReactionThemeType":"NPC 反应主题","ItemNpcRoomLayoutLimit":"NPC 房间布局限制","ItemNpcRoomReplaceCategory":"NPC 房间替换类别","ItemOrderSale":"订购销售参数","ItemOutfitInfo":"穿搭信息","ItemPlayerTopsBottomsForm":"玩家上下装形式","ItemPriorityPlace":"优先放置","ItemRandomColorGroup":"随机颜色组","ItemRegionFilter":"地区筛选","ItemSize":"尺寸引用","ItemUICategory":"UI 类别","ItemUIFurnitureCategory":"UI 家具类别","ItemUnitIcon":"单位图标","LampType":"灯具类型","LocalWindType":"局部风类型","NpcFtrWatchPos":"NPC 家具观察位置","NpcGender":"NPC 性别分类","NpcOutfit":"NPC 穿搭","OutfitSE":"穿搭音效","Price":"原始价格参数","RideHeight":"乘坐高度","Seasonality":"季节性","WallPlaceType":"墙面放置类型","BridgeTypeId":"桥梁类型 ID","ColorGroupSortId":"颜色组排序 ID","DiyRecipeID":"DIY 配方 ID","FakeArtConvertId":"赝品转换 ID","FloorTableId":"地板表 ID","ItemShareTextureUniqueID":"共享纹理 ID","RemakeID":"改造 ID","SlopeTableId":"坡道表 ID","UniqueID":"唯一 ID","WallTableId":"墙纸表 ID","AITagBitRankA":"AI 标签 A 级","AITagBitRankB":"AI 标签 B 级","AITagBitRankC":"AI 标签 C 级","AITagBitRankS":"AI 标签 S 级","CanHide":"隐藏相关标志","CanNotLookFace":"不可看脸相关标志","CaptureClosetIcon":"衣柜图标捕获标志","CaptureDiyIcon":"DIY 图标捕获标志","CaptureDoorOrnamentIcon":"门饰图标捕获标志","CaptureFtrIcon":"家具图标捕获标志","CaptureGardeningIcon":"园艺图标捕获标志","CapturePreset":"捕获预设","DefaultSwitch":"默认开关","FrontSwitch":"正面开关","HasJmp":"Jmp 相关标志","IsSwingFtr":"摆动家具标志","ItemHHADirection":"快乐家协会方向","ItemName":"道具名称字段","ItemReleaseVersion":"道具发布版本","Label":"标签","NpcDefaultSwitch":"NPC 默认开关","ResName":"资源名称","RumbleForEdit":"编辑震动参数","ToiletType":"厕所类型","TouchRumble":"触摸震动","ValidEffect":"有效效果标志"}
def value(b,f):
    t=f["declared_type"] or ""
    if f["span_status"]!="equal" or not f["exact_name"]:return b.hex()
    if t=="hshCstringRef":return f"0x{int.from_bytes(b,'little'):08X}"
    if t.startswith("string"):
        try:return b.split(b"\0",1)[0].decode("utf-8")
        except UnicodeDecodeError:return "hex:"+b.hex()
    if t=="f32":
        x=struct.unpack("<f",b)[0]
        return x if math.isfinite(x) else "hex:"+b.hex()
    return int.from_bytes(b,"little",signed=t.startswith("s"))
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--romfs",type=Path,required=True);p.add_argument("--out",type=Path,required=True)
    a=p.parse_args();out=a.out.resolve();rom=a.romfs.resolve()
    if out.is_relative_to(rom) or rom.is_relative_to(out):raise ValueError("output must be separate")
    d=json.loads((ROOT/"Research/ItemMetadataReadable/ItemParam.field_dictionary_v11.json").read_text("utf-8"))
    fs=d["fields"];raw=(rom/"Bcsv/ItemParam.bcsv").read_bytes()
    count,size,n=struct.unpack_from("<IIH",raw)
    assert (count,size,n)==(11178,548,107) and raw[12:16]==b"VSCB"
    assert hashlib.sha256(raw).hexdigest()=="9f31230158ab9ace881fe6e5c64579e206f5318646d8d77d8ac7c197abed3609"
    assert [(int(f["hash"],16),f["offset"]) for f in fs]==[struct.unpack_from("<II",raw,28+8*i) for i in range(n)]
    for i,f in enumerate(fs):
        assert f["span"]==(fs[i+1]["offset"] if i+1<n else size)-f["offset"]
        if f["exact_name"]:assert zlib.crc32(f["hashed_string"].encode())==int(f["hash"],16)
    assert sum(bool(f["exact_name"]) for f in fs)==91
    fields=[{**f,"column":f["exact_name"] or "hash_"+f["hash"],"description_zh":GLOSS[f["exact_name"]] if f["exact_name"] else "未恢复原版字段；保留完整原始字节","meaning_status":"name_gloss_not_runtime_proof" if f["exact_name"] else "unknown"} for f in fs]
    names=[f["column"] for f in fields];assert len(set(names))==107
    out.mkdir(parents=True,exist_ok=False)
    (out/"field_dictionary.json").write_text(json.dumps({"source":{k:v for k,v in d.items() if k!="fields"},"fields":fields},ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    with (out/"field_dictionary.csv").open("x",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(fields[0]));w.writeheader();w.writerows(fields)
    db=sqlite3.connect(out/"itemparam_named.sqlite3")
    try:
        db.execute("CREATE TABLE itemparam_named(item_id INTEGER PRIMARY KEY,row_sha256 TEXT NOT NULL,raw_row BLOB NOT NULL,"+",".join('"'+n+'"' for n in names)+")")
        db.execute("CREATE TABLE field_dictionary(column_name TEXT PRIMARY KEY,crc32 TEXT,description_zh TEXT NOT NULL,definition_json TEXT NOT NULL)")
        db.executemany("INSERT INTO field_dictionary VALUES(?,?,?,?)",((f["column"],f["hash"],f["description_zh"],json.dumps(f,ensure_ascii=False)) for f in fields))
        sql="INSERT INTO itemparam_named VALUES("+",".join("?" for _ in range(110))+")"
        with (out/"itemparam_named.csv").open("x",encoding="utf-8-sig",newline="") as fc,(out/"itemparam_named.zh-CN.csv").open("x",encoding="utf-8-sig",newline="") as fz,(out/"itemparam_named.json").open("x",encoding="utf-8") as fj:
            w,z=csv.writer(fc),csv.writer(fz);w.writerow(["item_id","row_sha256"]+names);z.writerow(["item_id｜道具 ID","row_sha256｜原版行 SHA256"]+[f["column"]+"｜"+f["description_zh"] for f in fields]);fj.write("[\n")
            for i in range(count):
                off=28+8*n+i*size;b=raw[off:off+size]
                uid=int.from_bytes(b[280:282],"little");h=hashlib.sha256(b).hexdigest()
                vals=[value(b[f["offset"]:f["offset"]+f["span"]],f) for f in fields]
                db.execute(sql,[uid,h,b]+vals);w.writerow([uid,h]+vals);z.writerow([uid,h]+vals)
                if i:fj.write(",\n")
                fj.write(json.dumps({"item_id":uid,"row_sha256":h,**dict(zip(names,vals))},ensure_ascii=False,allow_nan=False))
            fj.write("\n]\n")
        db.commit()
        assert db.execute("SELECT COUNT(*) FROM itemparam_named").fetchone()[0]==11178
        assert db.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
    finally:db.close()
    (out/"manifest.json").write_text(json.dumps({"rows":count,"fields":n,"exact_names":91,"unknown_fields":16,"runtime_verified":False,"source_sha256":hashlib.sha256(raw).hexdigest(),"artifacts":{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir()}},indent=2)+"\n",encoding="utf-8")
if __name__=="__main__":main()
