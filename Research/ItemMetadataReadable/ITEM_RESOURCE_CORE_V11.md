# ItemResourceCore V1.1 — ItemParam 字段恢复

通过 [CRCPedia ItemParam](https://alexislours.github.io/crcpedia/tables/ItemParam.html) 历史 1.6.0 字段名称（CC BY 4.0，CRCPedia contributors）与 3.0.3 原始字段哈希重新计算匹配，91/107 命中。不是声称从 ELF 恢复了 91 个原始字符串；BCSV 保存的是 hash，名称是外部候选经 CRC32 独立校验。旧 14 个已知字段中 8 个别名升级为实名，新增 77 个之前未列出的字段。

- 86 个已命名字段的声明字节宽度与 BCSV 列跨度一致。
- AITagBitRankA/B/C/S 名称 CRC 对应 u8，但列跨度 7；ValidEffect u8 列跨度 4。全跨度原样保留，不假定填充字节无用。
- 16 个未命名字段仍保留原始十六进制、位置和跨度；不填造语义。
- CapturePreset string32 (FC275E86) 是旧 original_kind 细类字符串的真实哈希匹配名；ItemKind.hshCstringRef (5270EB75) 是独立行为类型字段；Label string50 (3FEBC642) 与 ResName string64 (48EF0398) 区分。
- ItemMenu、ItemSize、ItemFrom、ItemCatalogType、ItemLayout、ItemOrderSale、DiyRecipeID、FakeArtConvertId、ItemUIFurnitureCategory 等已进入字典。获得途径、交易、家具布置的具体行为仍需原版消费者验证。
- 已有 01A74014/01A74018 → 01A740B4/01A740FC 的 ItemKind 字段访问证据及 01AED730 的 Price 访问证据，参见 docs/ACNH303_ADB017_044_ISLAND_ITEM_CAPABILITIES.md。新增扫描器验证 NSO/ELF 代码一致、全 107 个哈希的同寄存器 MOVZ/MOVK 候选，记录原始指令、附近 CMP/LOAD；这些仍不是表身份或完整寄存器数据流的证明。

执行：`python Scripts/acnh303_itemparam_field_recovery.py --root . --out artifacts/itemparam-v11`。依赖 lz4/capstone。输出全量具名 CSV.GZ、原始值域分布、按行为分类的未知字段分布、原始 ELF 指令候选、manifest。CI 尚需实际完成，运行时结论不提升。
