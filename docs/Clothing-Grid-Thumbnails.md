# Clothing grid thumbnails V1 candidate

[[Clothing-Dual-Texture-API]] · [[Clothing-Texture-Pairs]]

PR #18 run 46605724246 confirmed 1,212/1,212 rows and 4,329 existing preview rows; both native WebViews in run 46605724174 decoded original 128x128 and 256x256 PNGs and switched family. Merged c6ac58bf6eb1d08f972651202383c8ffa4f4952b.

The Studio session now caches the 606 exact family pairs once, adds the FtrIcon member to the list index only if no existing thumbnail association exists, and retains ClosetIcon for explicit detail preview. Evidence class clothing_ftr_static_family is distinct from native_layout and never signifies original runtime selection. Expected association count 9,772/11,178, missing 1,406; native 1,261, derived 1, name candidate 7,904 unchanged. NPC 483/489 unchanged. The full test verifies every new path and catalog digest and old coverage counts. Actual WebView renders the shared grid picture and decodes one genuine FtrIcon, and regression retains both-family detail switch. Not all local PNG bytes are guaranteed present. No release database write or SKU promotion.

Actual CI required before claiming new coverage.
