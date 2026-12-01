# 全量资源整合验收

[[ACNH Studio]] · [[Common-Remake-Resources]]

## 合并前验收

[跨分支审计脚本](../Scripts/audit_resource_integration.py) 使用固定的八个分支快照，
检查原始和历史转换 Manifest 的数量、Git Blob、跨分支同路径不同内容、大小写冲突、
不同路径相同 Git Blob，并对这些重复内容重新计算 SHA256。
报告保留完整提交 SHA；同内容的不同路径不自动删除。单独的资源分支归档数量不是合并后的唯一文件数。

[GitHub Actions](../.github/workflows/resource-integration-audit.yml) 运行真实 Git fixture
和只读资源审计；未完成 Manifest 或路径冲突阻止合并验收。该门禁仅覆盖资源路径，
不替代 Git 源码合并检查、数据库完整性、解码复验或人工冲突处置。

## 资源与数据库

| 模块 | 验收约束 |
| --- | --- |
| NPC | 保留 491 原始参数行及 489 个身份，不能以名称去重原始行 |
| NPC 图片 | 1934 原始图片记录、1909 精确关联；未关联项不得猜测 |
| 多语言 | 14 locale；保留 missing 和 candidate 状态 |
| ItemParam | 11178 行、107 个原始字段，其中 16 个尚未实名 |
| 道具几何及改造 | 原始类型、变体证据及属性分别保留；不得用名称模糊关联 |
| 解析重建 | 历史快照完整不代表当前解码器等价；单独验证 |

## 下一步

- 完成转换归档并生成最终 Manifest。
- 读取 CI 审计报告，处理跨分支冲突，确认重复路径的保留策略。
- 以 ResName、原生 ID、源表及行索引建立可追溯联合数据库。
- 对固定原版输入独立重新生成 SQLite、CSV、JSON 及 PNG；保存差异。
- 通过完整门禁后再整合 main。

本页不声明数据库整合或新解码已经完成。

## NPC 联合数据库 V1

[构建脚本](../Scripts/build_npc_integration.py) 从固定的 rebuilt、metadata、villager-images 提交读取输入，交叉核对 source_table + source_index 与 ResName 及 14 locale 名称状态。保留原始行字节、字段值、字段原始十六进制及属性 JSON。图片以已确认 ResName 关联身份，未知或身份不存在的记录独立保留，不做模糊匹配。

输出 npc.sqlite3、npc.manifest.json；包含 npc_identity、npc_source、npc_locale、npc_source_locale、image_asset、provenance 以及 npc_with_images 视图。输入文件的 SHA256 和提交固定在输出清单中；图片链接中的 SHA256 为历史证据，不代表本次重新解码或重新哈希实际图片字节。数据库完整性与外键由 SQLite 校验；publication_ready 保持 false。

[独立 CI](../.github/workflows/npc-integration.yml) 从 GitHub 分支重新构建并上传数据库及清单；实际运行结果以 CI 为准。
