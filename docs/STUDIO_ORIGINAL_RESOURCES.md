# Studio 原始资源归档

原始目录保留为 `e10617820db06889e1638499478da0de_NCA/1/`，固定源提交 48f6c579c52ad3a4fe1d12957b0e3060f2244d76。不会改名、重压缩或把 PNG 当作原版 .zs。

范围：全部 Bcsv、全部 Message、Param/Field（岛屿/房间预设与 NPC 花园）、五种 Model/Layout 图标家族（FtrIcon、ClosetIcon、GardeningIcon、NpcIcon、NpcBromide）。海报与照片道具属于 FtrIcon，不重复计数。全 3D 模型、音频、可执行文件不在本次范围。历史预期 32,626 个原版图标来源；实际导入必须从 Git tree 核对并逐文件验证 Git blob 与 SHA256。

本地：

```powershell
python Scripts/import_studio_resources.py --destination . --source D:/ACNH_Resources
# 或不指定 --source，从固定 GitHub 源提交进行部分克隆
python Scripts/import_studio_resources.py --destination .
````

导入可恢复，已有文件必须字节完全相同；不删除旧文件。全部完成才写 resource-manifests/original-3.0.3.json。GitHub 发布使用独立 resource/acnh-3.0.3 分支，分批非强制推送，不把未完成的分支当作正式发布。仓库为公开仓库，仅在具备相应素材分发权时运行发布操作。

转换参见 ACNH_RESOURCE_UPGRADE_GUIDE.md。原始资源与输出分离，未知字段保留哈希和原始 bytes；图片使用已验证的 wimgt，不能将解码成功等同于原版 UI 合成一致。
