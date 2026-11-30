---
title: "版本升级流程"
tags:
  - acnh
  - studio
  - resources
baseline: "3.0.3"
---

# 版本升级流程

[[00-Home|首页]] · [[01-Resource-Architecture]] · [[02-Original-RomFS]] · [[06-Image-Conversion]] · [[07-Database-Exports]] · [[09-Verification]]

新版本使用独立路径及固定提交。先 inventory/diff，再核对 BCSV 结构、主键、MSBT 原始字节差异；图片按源 SHA 和解码器指纹重用缓存；重建目录及数据库；独立验证后提交。当前 Studio 一键入口仍以 3.0.3 固定基线为目标，不声称已经自动适配未来任意版本。

[Convert-StudioResources.ps1](../Scripts/Convert-StudioResources.ps1) · [[ACNH_RESOURCE_UPGRADE_GUIDE]]。
