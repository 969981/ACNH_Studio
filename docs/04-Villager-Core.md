---
title: "村民属性、元数据及图片"
tags:
  - acnh
  - studio
  - resources
baseline: "3.0.3"
---

# 村民属性、元数据及图片

[[00-Home|首页]] · [[02-Original-RomFS]] · [[03-Item-BCSV]] · [[05-Localization]] · [[06-Image-Conversion]] · [[07-Database-Exports]]

原版 NmlNpcParam、SpNpcParam、NmlNpcRaceParam、NpcLooksParam、NpcLife、NpcInterest 等。普通村民历史基线 417 名，特殊 NPC 74 行。ResName 是关联候选键，不使用译名作主键。头像、照片、海报、照片道具为不同家族。

头像及照片原版来源参阅 [[ACNH303_ROM_VILLAGER_PHOTO_EXTRACTION]]；参数证据参阅 [[ACNH303_R74_R75_ORIGINAL_ITEM_NPC_METADATA_AND_LANGUAGES]]。原版模型、骨骼与动态动作不属于当前图标归档范围。

## 特殊 NPC 资源名重复（V1.1）
原版 SpNpcParam 的 74 行只有 72 个独立 ResName；`NpcSpTkk`、`NpcSpRcm` 各有两条参数记录。普通村民 417 个身份，加上特殊 NPC 72 个资源身份，共 489 个资源身份、491 个来源行。`npc_source` 外键关联原始 `bcsv_row`，保留所有行；不把资源身份误作所有运行时角色身份。见 [[07-Database-Exports]]。

完整属性导出、14 地区名称和图像关联的交付入口：[[11-Recovered-Metadata]]。
