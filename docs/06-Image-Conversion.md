---
title: "原生图像转换"
tags:
  - acnh
  - studio
  - resources
baseline: "3.0.3"
---

# 原生图像转换

[[00-Home|首页]] · [[02-Original-RomFS]] · [[04-Villager-Core]] · [[09-Verification]]

原版 .Nin_NX_NVN.zs → FRES/BNTX → BRTI → wimgt → PNG。保存源 SHA256、BNTX 指纹、原版纹理名称、PNG SHA256/尺寸/CRC。五家族 FtrIcon、ClosetIcon、GardeningIcon、NpcIcon、NpcBromide。海报及照片道具包含于 FtrIcon。

历史 PNG 必须来自实际来源证据，不能把 CDN 混合目录整体当作原版。历史复制与新版重解码是不同验收层级。[[ACNH303_R69_R73_ALL_FOUR_ORIGINAL_ICON_FAMILIES]] · [[ACNH303_ROM_VILLAGER_PHOTO_EXTRACTION]]。

[resource_upgrade_images.py](../Scripts/resource_upgrade_images.py) · [resource_upgrade_legacy_images.py](../Scripts/resource_upgrade_legacy_images.py) · [import_converted_resources.py](../Scripts/import_converted_resources.py)。
