# 通用改造资源归档

[[ACNH Studio]] · 3.0.3

原版 BCSV 与14地区 String 压缩包位于 resource/acnh-3.0.3（固定 03caad47a803cf2fb4d80724394aa9fce987cad2），17 个文件 Git Blob 与上游一致。main 保留六个历史 CSV/JSON 文件和 Scripts/export_common_remake.py。独立 CI 从固定原版分支真实解包 56 个 MSBT 到 UnPack/1/Message/String_<locale>/Remake/，生成 derived/studio/3.0.3/remake-common 下 CSV、JSON、SQLite、中文字段字典和 SHA 清单，再提交到 resource/remake-3.0.3；待 CI 验收。原版共享文本不推断运行时显示映射。
