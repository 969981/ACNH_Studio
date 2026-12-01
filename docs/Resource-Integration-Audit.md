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

## ItemIntegrationCore V1

[构建器](../Scripts/build_item_integration.py) 从固定 metadata、itemparam-named、rebuilt、converted 与 main 快照读取数据，校验已归档数据库解压后 SHA256、SQLite 完整性及原始行字节一致性。原版 ItemParam 实名和未知字段并存。独立保留原始参数表、14 地区名称状态、配方产物与材料证据。

新增 native_item_fields、native_field_dictionary、catalog_item、recipe、recipe_material、image_path_candidate、item_image_candidate、integration_provenance 与 item_integrated 视图。图片仅为大小写敏感的文件 stem 等于 ResName 的候选，尚非原生纹理绑定；尺寸与改造引用不等于运行时几何验证。无匹配配方 ID 保留声明值和 NULL 外键。

[独立 CI](../.github/workflows/item-integration.yml) 生成 item.sqlite3 和 manifest，保留固定提交、输入哈希、覆盖数量和未解析记录。后续单独验证原版 PNG 证据、变体和几何，不允许将 publication_ready 或 runtime_verified 直接设为 true。

## ItemCapabilityCore 集成

[能力集成构建器](../Scripts/build_capability_integration.py) 从原版归档读取 ItemKind、ItemParam BCSV，从历史转换归档读取对应 CSV 与 schema JSON，重新执行已迁入的 V1.4 静态能力解析器。与 ItemIntegrationCore 按 item_id + 原版行 SHA256 逐条匹配，保留静态旗标、堆叠候选、记录编码模型、特殊掉落候选、策略及证据。所有运行时能力字段仍未知，禁止把候选当作已授权派送 SKU。

独立 capability 数据库保留原始 schema 和约束；联合数据库中的 cap_ 表是数据快照，重建 item_id 唯一索引和联合视图，但不声称复制了全部约束。最终哈希以 capability-integration.manifest.json 为准，item.manifest.json 为添加能力前的基线证据。

## 历史家具研究来源

- [ItemVariantCore](https://github.com/969981/ACNH_Resources/blob/3.0.3_Unpack/Scripts/acnh303_item_variant_core.py)：依赖 V1.8 能力库和原生参数域证据。
- [ItemRemakeCore V1.8](https://github.com/969981/ACNH_Resources/blob/3.0.3_Unpack/Scripts/acnh303_item_capability_v18.py)：改造能力域和静态图案、围栏目录。
- [FurniturePlacementCore R14T](https://github.com/969981/ACNH_Resources/blob/room-r14d-native-audit/Scripts/room_r14t_placement_core.py)：原版摆放参数与 enum 证据。
- [FurnitureGeometryCore R14H](https://github.com/969981/ACNH_Resources/blob/room-r14d-native-audit/.github/workflows/room-r14h-support-geometry.yml)：原版模型几何和 GLB roundtrip 验收。

上述后三类研究产物仍需取得实际 artifact 或重建，不以源码存在作为数据入库证明。

## 原生改造及变体重放 V1

[[Resource-Integration-Audit]] · [上游已验收固定提交 ac264ca](https://github.com/969981/ACNH_Resources/commit/ac264ca1c97453b61383a0b28cad2bc061090c0f) · [历史 CI](https://github.com/969981/ACNH_Resources/actions/runs/46328572782)

[重放 CI](../.github/workflows/native-variant-replay.yml) 固定上游提交并按既有 sparse checkout 范围及 Python 构建顺序重建 Capability V1.4→V1.8、改造原生域及 Variant V1.0.1→V1.1.4。此轮不重复历史 C#/TS SDK 测试。独立 [验证器](../Scripts/validate_native_variant_replay.py) 检查两份数据库 integrity/foreign_key、清单 SHA256、11178 道具与 1306 改造参数、变体父项 item_id/remake_id 精确关联、SKU 与运行时标志未被提升；记录与历史已接受数据库 SHA256 的字节等价性，差异不自动视为语义等价。

输出保留两份原始约束数据库、相关清单和 replay 报告；尚未并入 Studio 单文件联合 SQLite，家具几何及摆放另行验收。

## 全量重解码与统一资源库发布门禁

[[06-Image-Conversion]] · [[07-Database-Exports]] · [[09-Verification]]

[32 分片重解码](../.github/workflows/fresh-image-audit.yml) 固定 original eccd218 与 converted c8f2d1d，按原版路径集合确定性分片，使用已校验 SHA256 的 nintoolbox v1.2。每个分片从空 cache 开始，保留原版 SHA256、BNTX SHA256、BRTI 名、PNG 字节及 RGBA 像素哈希，并与历史证据比较；报告区分 byte_equal、pixel_equal、pixel_difference、no_exact_historical_evidence、failed。非等价图片留作 review-images，不覆盖既有 PNG；全量覆盖且全部等价才通过新门禁。各分片内部允许对相同 BNTX 去重。历史同步与新解码验收严格区分。

[统一 SQLite](../Scripts/build_unified_resource.py) 从已验收 Item/NPC 构建器及固定 upstream V1.8/V1.1.4 重放数据库生成查询库。校验所有道具行 SHA256 与变体父项 Item ID/RemakeID，保留原版数据库和清单。历史图片关联以源路径、SHA256、BRTI 名、PNG SHA256、历史报告为证据，variant layout 还须与归档 Git Blob 相同；未纳入归档范围的模型/纹理或不一致路径分别保留状态。该关联仅证明静态资源证据，不证明运行时选择器或 SKU。

合并前检查完整归档审计、全量重解码及统一 SQLite CI；不因 Git mergeable=true 就将候选标记为已发布。统一库中带 cap_/variant_/npc_ 前缀的表为查询快照，原始完整约束数据库独立保留，联合库关键 ID 重新建索引。当前尚不包括家具几何及房间布局的完整联合数据。

## 图片证据补齐与 V1.1 发布候选

[[06-Image-Conversion]] · [[07-Database-Exports]] · [[09-Verification]]

全量新解码 [46557897896](https://github.com/969981/ACNH_Studio/actions/runs/46557897896) 的 32 个分片全部成功，原版 32626 个源均完成解码，32207 个与历史 PNG 字节一致，419 个缺少精确历史证据，0 个解码失败及已发现像素差异。严格历史等价门禁失败，不意味着新解码失败。

[补齐脚本](../Scripts/close_image_evidence.py) 固定上述 run 及 [统一库 46558064232](https://github.com/969981/ACNH_Studio/actions/runs/46558064232)，对全部分片、原版 manifest、原始 BRTI 名及 PNG/RGBA 哈希逐项校验；419 个新图像单独归档，不覆盖历史 PNG 或将历史等价标志改为 true。V1.1 新增全量 fresh_image_source、fresh_variant_image_link 与 item_variant_images_v11；输出缺失变体具体 ID 和归档范围外引用角色统计。

[闭环归档 CI](../.github/workflows/image-evidence-closure.yml) 验收后发布至 resource/fresh-images-3.0.3，包含 supplemental-image-manifest.json、fresh-image-audit.json、closure-manifest.json、419 PNG 与压缩统一 SQLite V1.1。最终 main 合并仍要求确认实际闭环结果及剩余变体，不自动放行运行时 SKU，也不将 3D 几何/房间资源纳入已验收范围。
