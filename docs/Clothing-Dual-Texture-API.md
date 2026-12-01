# Clothing dual texture API V1 candidate

[[Clothing-Texture-Pairs]] · [[Clothing-Icon-Native-Consumers]] · [[Static-Preview-Evidence]]

PR #17 run 46604945798 passed: FtrIcon and ClosetIcon each have one original ELF literal address and one sampled direct ARM64 code reference. GardeningIcon and DIYRecipeIcon positive controls also passed. Native loader and runtime selection remain unverified.

For the 606 previously ambiguous items, the Rust Catalog exposes clothing_texture_pairs and Tauri exposes catalog_clothing_textures. Require exactly two distinct PNG and RGBA hashes, one exact native name, one FtrIcon 128x128 and one ClosetIcon 256x256. The immutable V1.3 release database remains unchanged. All 1,212 API rows must match independent Python clothing pair evidence, including identity, family, path, dimensions and digests. The old 4,329 static evidence rows and unique-name exclusion policy remain unchanged.

The detail inspector offers an explicit family selector; FtrIcon is a Studio UI default only. Both PNGs use the existing byte-verified loader. Native WebView smoke must decode both genuine archived PNGs and check expected dimensions and switch behavior. No list coverage or SKU promotion; no Nintendo runtime binding assertion. Merge only after actual CI.
