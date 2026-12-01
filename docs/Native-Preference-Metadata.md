# 道具风格与村民偏好元数据

[[Common-Remake-Resources]]

固定上游 08e9e722b4054ef5c9eb1599ff1e2add3b4d2df3，原版 CI 46550889796 已通过。main 的 Scripts/native-preference 两个核心解析脚本与上游 Blob 一致，依赖及原版 NSO/ELF 由归档 CI 从固定上游检出，不重复提交程序二进制。原始道具与村民 BCSV 保留原解包路径，原版 AITag 从固定上游读取。CI 重建 style/aitag 两套 CSV/JSON/SQLite，核对稳定 CSV SHA、每文件清单、SQLite integrity，产物提交到 resource/preference-3.0.3。当前只完成归档流程提交，实际归档待 CI。风格与标签参数为静态子评分/候选，并非好感度或完整实机服装推荐。
