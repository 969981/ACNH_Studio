# ACNH 3.0.3 全道具资料索引 V2

## 原版可读数据与分类

所有 BCSV 原件在 `e10617820db06889e1638499478da0de_NCA/1/Bcsv/`；对应 CSV 与字段偏移 JSON 在 [UnPack/1/Bcsv](../../UnPack/1/Bcsv)。原版 ID、行索引、标签 CRC32 与 NHSE enum 序号是不同域，不应混用。

| 资料 | 原版来源 | 已归档可读文件 |
|---|---|---|
| 道具身份、107 字段、548 字节/行 | ItemParam.bcsv | [完整 CSV](../../UnPack/1/Bcsv/ItemParam.csv)、[R84 字段/原始字节技术文档](../../docs/ACNH303_R84_ITEMPARAM_107_FIELDS_SOURCE_AND_EXPORT.md) |
| 189 原版类别 ID、Label、十六进制、堆叠 | ItemKind.bcsv | [native_kind_index.csv](native_kind_index.csv)、[18 个行为标记](ItemKind.named.csv) |
| 28 原版尺寸定义 | ItemSize.bcsv | [native_size_index.csv](native_size_index.csv) |
| 256 家具 UI 类别 | ItemUIFurnitureCategory.bcsv | [native_furniture_category_index.csv](native_furniture_category_index.csv) |
| 117 服装/装备类别 | ItemOutfitCategory.bcsv | [native_outfit_category_index.csv](native_outfit_category_index.csv) |
| 618 背包菜单图标定义 | ItemMenuIcon.bcsv | [native_menu_icon_index.csv](native_menu_icon_index.csv) |
| 服装组、颜色、筛选、排序、来源、操作菜单 | ItemClothGroup / ItemColor / ItemFilter / ItemStrSort / ItemFrom / ItemUIContextMenu / ItemAct | [原版 CSV/JSON 目录](../../UnPack/1/Bcsv) |
| 改造与 DIY | ItemRemake / ItemRemakeCommonPattern / RecipeCraftParam | [原版 CSV/JSON 目录](../../UnPack/1/Bcsv)、[变体工具](../../Scripts/acnh303_item_variant_core.py) |
| 14 地区原版名称 | Message/String_{locale}.sarc.zs | [R82 压缩 SQLite](../../assets/evidence/rom-database/r82-acnh303-villager-provenance.sqlite3.zst)、[原版名称技术文档](../../docs/ACNH303_R76_R81_NATIVE_MULTILINGUAL_ITEM_DATABASE.md) |

本轮五张索引由实际 CSV 生成，源 blob 及行数见 [native_index_sources.json](native_index_sources.json)。28 个尺寸的宽深半格值均与原始 Label 表示一致，例如 3x0.5 与 0.5x0.5_Pillar 也在原版表内，不能用 NHSE 的未知尺寸 1x1 回退替代。墙饰的第二维为名义高度，不是地面占地深度；名义格子不等于真实碰撞形状。

## 原版 ID 与内部字节

- UniqueID u16：ItemParam 行内偏移 280 (0x118)，例如 ID 3557 = 0x0DE5，小端 E5 0D。
- 细类字符串：hash_FC275E86，偏移 321 (0x141)；基类 CRC32：hash_5270EB75，偏移 112 (0x70)。既有 ItemCapabilityCore 通过原生基类 CRC32 建立 11,178 件关联，不能把同名/前缀推断当作最终映射。
- 尺寸：hash_E06FB090，偏移 200 (0xC8)；菜单图标：hash_348D7B06，偏移 132 (0x84)。全量导出器尝试与原版 Label CRC32 精确连接；不匹配留空，覆盖率需实际运行确认。
- 价格原始位：hash_718B024D，偏移 240 (0xF0)；保留原始 u32，不将价格直接当作商店最终交易价。
- 原版 ItemParam 的整行 548 字节与实际背包/地图物品的 8 字节实例记录是不同结构。

8 字节实例：偏移 0 u16 ItemID；偏移 2 u8 flag2；偏移 3 u8 flag3；偏移 4 u32 FreeParam，小端。普通堆叠且实例资格成立时，FreeParam 低字节是数量减一；不能套用到全部实例。详见 [离线 codec](../../Scripts/acnh303_item_record_codec.py)、[原生行为研究](../../docs/ACNH303_ADB017_044_ISLAND_ITEM_CAPABILITIES.md)。

## 堆叠及名称

之前 ItemCapabilityCore 源码固定校验的原版类别分布（静态，不是运行时实测）：

| s16 | 道具数量 |
|---|---:|
| 0 | 10808 |
| 3 | 4 |
| 5 | 2 |
| 10 | 183 |
| 30 | 26 |
| 50 | 36 |
| 99 | 1 |
| -1 | 118 |

- -1 是特殊数量编码：已记录 108 个铃钱面额与 10 个大头菜面额。保留 ID 和面额，不等价普通堆叠 10。
- 原版 14 locale 为 CNzh TWzh JPja KRko USen EUen USes EUes USfr EUfr EUde EUit EUnl EUru。
- 已有 [14 locale 导出说明](../../docs/23-Web-14Locale-Item-Villager-Export.md) 记录 156,492 个 item×locale 槽位：75,712 个直接关联、72,296 个服装组候选、8,484 个缺失。候选和缺失不自动填造。
- 已有网页导出 CI [45199513614](https://github.com/969981/ACNH_Resources/actions/runs/45199513614) 是历史结果，不是本轮新工具的验收。

## 全量统一导出

```powershell
py -m pip install zstandard
py Scripts/acnh303_item_full_metadata.py --root . --out artifacts/item-full-metadata
```

新脚本在本地生成 items_complete.csv（ID/LE/分类/尺寸/图标/堆叠/18 flag/14 名称及状态）、items_raw107_and_names.jsonl.gz（完整 548 字节 HEX、107 字段值与字节、名称原始键及状态）、manifest.json（覆盖率）。不修改原版资源。尚未在完整仓库运行本轮新脚本；全量文件是预期输出，不声称已生成。运行时拾取、联机携带、改造选择、碰撞尺寸不由这些静态字段直接证明。
