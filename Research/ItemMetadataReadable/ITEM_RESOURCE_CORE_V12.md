# ItemResourceCore V1.2 — 原版枚举域与参数加载器
关联文档：[[ITEM_RESOURCE_CORE_V11]]、[[ITEM_RESOURCE_CORE_V1]]、[[COMPLETE_ITEM_DATA]]。

## 原版字符串域
从原始 BCSV 字节读取 12 张表的 Label/ResName 和 ID，按具体字段建立 13 个限定域（Color1/Color2 共用 ItemColor）。CRC32 完全相等且域内唯一时才输出 label。未匹配或碰撞不填充。对其余 hshCstringRef 字段与九个未知四字节字段，从匹配 NSO 的只读/数据段扫描 NUL 结尾 ASCII 标识符，仅作为候选，不自动命名或绑定字段。ItemPlayerTopsBottomsForm 等映射属于待验收的表身份假设，覆盖率不足不得宣称完整。

## ELF 参数加载器
按精确 ItemParam.bcsv 字符串定位 ADR X0 / ADRP X0 + ADD X0 + RET 形式的文件名 getter。通过原版 RELA/RELR 查找 getter 指针槽，按社区 BCSV 读取类的 vtable 布局尝试恢复 Load/Reload/GetFileName/Clear/SetupRows 等候选。保留每条原始指令和重定位；不能据位置 alone 宣称方法语义已证实。参考 https://acnhmodding.github.io/reverse-engineering/useful-scripts/ 。不改写原版程序。

## SQLite
扩展 V1.0 的 item_resource_core.sqlite3：
- item_param_field: 107 字段名称、原始偏移、宽度、证据。
- item_param_named: 11,178 道具具名列（91实名+16原始hash）；原始字节与 item_raw 逐行对比。
- item_param_enum: 各字段实际出现的 CRC32 数值、限定域标签、候选和出现次数。
- item_resource_readable: 来源、颜色、家具类别、价格、DIY、改造及原有道具信息联合视图。

```sql
SELECT id, internal_name, source_label, color1, color2, furniture_category,
       original_price, diy_recipe_id, remake_id
FROM item_resource_readable WHERE id=3557;
```
Price 是原始 s32 参数，非已证明的实际交易价。其余未恢复字段保留完整跨度。CI 生成原版枚举字典、覆盖率、加载器候选和扩展数据库；提交时尚未验收。