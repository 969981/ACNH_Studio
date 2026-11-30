---
title: "道具及 BCSV 数据"
tags:
  - acnh
  - studio
  - resources
baseline: "3.0.3"
---

# 道具及 BCSV 数据

[[00-Home|首页]] · [[02-Original-RomFS]] · [[04-Villager-Core]] · [[05-Localization]] · [[07-Database-Exports]]

ItemParam、ItemKind、ItemSize、ItemRemake、ItemClothGroup、ItemAct、ItemFilter、RecipeCraftParam 等位于 Bcsv/。原版历史基线 11,178 道具、924 配方。保留字段 CRC32、偏移、宽度、原始行字节和解析值。未知业务字段保持未知。

[acnh_formats.py](../Scripts/acnh_formats.py) · [unpack_acnh.py](../Scripts/unpack_acnh.py) · [resource_upgrade_bcsv.py](../Scripts/resource_upgrade_bcsv.py) · [resource_upgrade_records.py](../Scripts/resource_upgrade_records.py)。

历史研究：[[ACNH303_R74_R75_ORIGINAL_ITEM_NPC_METADATA_AND_LANGUAGES]]。行为标志不能直接等同于实际运行时拾取权限。
