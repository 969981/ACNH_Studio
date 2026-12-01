# Clothing icon native consumers V1 candidate

[[Clothing-Texture-Pairs]] · [[Static-Preview-Evidence]]

Actual pair audit 46604047894 recovered 606 ClosetIcon/FtrIcon pairs with dimensions 256x256 and 128x128 respectively (example item 148). 1,210 of 1,212 sources have historical byte equality, 2 have freshly decoded provenance. The 13,054 control variant links use FtrIcon. These support distinct named resource families, not Nintendo runtime UI context.

The upstream R64 report (pinned ACNH_Resources c7bb6e277043dbde93b2806d265015e6a98dc382) searched Layout_FtrIcon_ and Layout_ClosetIcon_ but did not probe the two bare family tokens. Neither full prefix matched. R67 independently verified two positive-control argument paths for GardeningIcon and DIYRecipeIcon. This candidate scans bare tokens and printable NUL-terminated containing strings, distinguishes interior addresses from string starts, checks the known positive-control xrefs, and preserves raw ARM64 instructions. No native consumer or runtime binding claims before actual evidence. The source ELF must match the known SHA256.

Branch creation in the resource repository failed; the read-only cross-repository CI here avoids writes to upstream. No production catalog changes or candidate promotion.
