---
title: "来源证据及验收"
tags:
  - acnh
  - studio
  - resources
baseline: "3.0.3"
---

# 来源证据及验收

[[00-Home|首页]] · [[01-Resource-Architecture]] · [[02-Original-RomFS]] · [[06-Image-Conversion]] · [[07-Database-Exports]] · [[10-Development-Log]]

原始文件需匹配固定 Git blob 并记录 SHA256；历史转换产物需匹配源仓库 Git blob，PNG 额外匹配来源报告。完整清单分别为 resource-manifests/original-3.0.3.json 与 converted-3.0.3.json。实际状态以清单及 GitHub Actions 为准，不以计划数量冒充已上传。

重新转换时独立验证源文件、图片完整性、SQLite integrity_check、外键、地区覆盖及失败列表。历史来源证据并不等于当前解码器等价或游戏 UI 合成一致。
