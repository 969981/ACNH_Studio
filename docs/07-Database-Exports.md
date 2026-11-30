---
title: "SQLite 与 JSON"
tags:
  - acnh
  - studio
  - resources
baseline: "3.0.3"
---

# SQLite 与 JSON

[[00-Home|首页]] · [[03-Item-BCSV]] · [[04-Villager-Core]] · [[05-Localization]] · [[06-Image-Conversion]] · [[09-Verification]]

历史产物原路径保留：UnPack/1/Bcsv/、UnPack/1/Message/、UnPack/1/Param/、assets/evidence/rom-database/。历史 R77、R80、R82 SQLite 压缩实体与 R84 数据均在归档范围。历史文件覆盖不等于完整重建。

[resource_upgrade_catalog.py](../Scripts/resource_upgrade_catalog.py) 重建七张原版核心表、SQLite 和 28 个地区 JSON，其他 BCSV 由通用解析器导出。新 schema 不直接等价于旧 R82/R84/Web14。

历史 Web14 输出格式及证据：[[23-Web-14Locale-Item-Villager-Export]]。
