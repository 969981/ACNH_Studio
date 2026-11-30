# ItemResourceCore V1.0 research and acceptance

本阶段新增独立 CI、全量联合导出、SQLite 验证器。原始资源不改写。当前提交时 CI 尚未运行完成。

## 实际恢复的配方字段

CRC32(name + " u16") 确认 UniqueID、Item、Material1..6、Amount1..6 共 14 个字段；NHSE GameBCSVDumper.GetRecipeList 独立使用 UniqueID 与 Item。原版解码 CSV 的 924 行得到 1809 非空材料槽和 3735 空槽（FFFE、数量 0），没有空槽非零或非空零数量。真实合成调用、产出数量及解锁条件仍未证实。独立 CI 将逐项与原始 BCSV 字节复核，并报告不存在于普通 ItemParam 的引用，不删除它们。

- [配方输出](recipe_outputs.csv)
- [配方材料及数量](recipe_ingredients.csv)
- [配方字段状态](RecipeCraftParam.field_status.csv)
- [ItemParam 107 字段状态](ItemParam.field_status.csv)：6 个带类型 CRC32 命中、8 个已有语义别名，93 个尚未列入已知字段。哈希命中不是运行时业务证明。

## FreeParam 及变体证据层

NHSE Item.cs 中 SystemParam 低两位为旋转，bit2 埋入、bit5 丢弃；AdditionalParam 低两位包装类型、bits2..5 包装纸色、bits6/7 标记。FreeParam 的 NHSE 普通堆叠视图为 Count u16 / UseCount u16；原版已有普通堆叠低字节 count-1 的独立静态证据，不得将二者混为全实例通用公式。NHSE 家具 BodyType mask 0x7、PatternSource mask 0x18、PatternChoice setter bits5..15（getter 右移5），花卉与地图扩展项另有重叠结构。仅记录工具解释，不提升为 3.0.3 所有原生语义。详见既有 ItemCapabilityCore / ItemVariantCore。保持未知位，避免用工具 setter 对未知原版数据直接改写。

## 统一导出及验收

```powershell
py -m pip install zstandard
py Scripts/acnh303_item_full_metadata.py --root . --out artifacts/item-resource-core
py Scripts/acnh303_item_resource_verify.py --root . --out artifacts/item-resource-core
```

新增 SQLite 包含 item、item_locale、item_raw、recipe、ingredient。尺寸和图标以原版标签 CRC32 匹配，未知留空。配方引用保留 known 标记，不对非普通 ItemParam ID 强行建立外键。运行时拾取、旋转碰撞、交易价格、耐久、获取途径、菜单生成、缺失语言名称仍需各自证据。

CI: .github/workflows/acnh303-item-resource-core.yml。产物由 CI artifact 提供；只有实际成功后才宣布全量导出通过。
