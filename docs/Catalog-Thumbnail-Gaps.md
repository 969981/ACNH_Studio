# Thumbnail association gap audit V1

[[Static-Resource-Release]] · [[Tauri-Catalog-Browser]]

Read-only triage against the exact V1.3 snapshot and the desktop thumbnail selection SQL. The accepted runtime statistics are 9,166/11,178 item associations and 483/489 NPC associations. Verify that baseline, enumerate all 2,012 missing items and six missing NPC identities, group by base kind, and inspect available original native fields (ResName, ItemShareTextureUniqueID, ClothGroup, ItemMenu, RemakeID). Compare native texture names and candidate peers with an existing thumbnail. Candidate categories can overlap; peers with the same field value are a research clue, not proof of shared texture semantics. Report absent fields explicitly. For missing NPCs, inspect archived name and declared-identity evidence. Candidate examples are bounded; full gap identities are included. The original database is hash-verified before/after and never modified. No newly verified links are asserted.

Run: `python Scripts/audit_catalog_thumbnail_gaps.py --output audit/thumbnail-gaps.json`.
