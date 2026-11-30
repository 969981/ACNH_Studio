---
title: 恢复后的道具与村民元数据
tags: [acnh, studio, metadata]
baseline: "3.0.3"
---

# 恢复后的道具与村民元数据

[[00-Home]] · [[03-Item-BCSV]] · [[04-Villager-Core]] · [[05-Localization]] · [[06-Image-Conversion]] · [[07-Database-Exports]] · [[09-Verification]]

## 真实入库
- [基础 catalog](https://github.com/969981/ACNH_Studio/tree/resource/rebuilt-3.0.3/derived/studio/3.0.3/catalog)：11178 items、924 配方、5838/5838 普通村民地区译名，SQLite/外键验收通过。
- [完整元数据](https://github.com/969981/ACNH_Studio/tree/resource/metadata-3.0.3/derived/studio/3.0.3/metadata)：90 个实际产物，447 个原版字段，1002 个 SQL 列中文定义。items_full 186 列；villagers_full 115 列；special_npcs_full 105 列。
- [具名 ItemParam](https://github.com/969981/ACNH_Studio/tree/resource/itemparam-named-3.0.3/derived/studio/3.0.3/itemparam-named)：107 字段，91 个 CRC32 精确实名，16 个未知字段保留原始字节。
- [字段字典](../metadata/)；[ItemResourceCore V1.2 研究](../Research/ItemMetadataReadable/ITEM_RESOURCE_CORE_V12.md)。

静态行为规则不能替代运行时权限；原版 Price 不是已证明买卖价；爱好是候选；特殊 NPC 名称未恢复，不伪造。具名列与历史别名独立保存。R82 已有村民图片来源证据 1934 条、1909 条精确资源名关联，目标仓库实际字节仍需独立验收。优先图像归档任务见 [archive-villager-images.yml](../.github/workflows/archive-villager-images.yml)。
