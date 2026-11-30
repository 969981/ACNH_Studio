---
title: "开发记录"
tags:
  - acnh
  - studio
  - resources
baseline: "3.0.3"
---

# 开发记录

[[00-Home|首页]] · [[09-Verification]] · [[08-Resource-Upgrade]]

## 2026-12-01
- 原始归档与转换脚本已建立；Windows/Linux 工具测试 [46457055016](https://github.com/969981/ACNH_Studio/actions/runs/46457055016) 成功。
- 原始迁移 [46456607078](https://github.com/969981/ACNH_Studio/actions/runs/46456607078) 正在分批提交。
- 新增历史转换实体归档，包含原版来源证据筛选的 PNG、BCSV/Message/Param 解包产物、历史数据库。
- 使用 Obsidian Markdown 双链、YAML 属性和入口索引维护文档。

未验收的全量资源、未来版本参数化及新构建发布仍需单独核实。

### 资源归档 V1.2
- 已实际回读原始文件 2,500、历史转换文件 1,500；数据库证据目录 26/26 文件 Git blob 与源一致。
- R77/R80/R82 历史 SQLite 压缩实体已经入库。
- 修正特殊 NPC 资源名重复导致的 SQLite 重建阻塞；保留 74 行与 72 个资源名的映射。
- 独立真实重建 CI [46459986443](https://github.com/969981/ACNH_Studio/actions/runs/46459986443) 已启动，结果待核验。
