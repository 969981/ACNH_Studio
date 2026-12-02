# NPC image gaps: original source identity audit V1

Source snapshot: ACNH Resources commit `8070bdffdaf57066e76b022e2f0b18d8220510f5`.
Studio catalog SHA256: `dc8920277a6a7b5435afe66800f7e3dedfd711bb597c23921b189f85ab7017cb`.

## Read-only findings (2026-12-02)

Re-read [SpNpcParam.csv](https://github.com/969981/ACNH_Resources/blob/8070bdffdaf57066e76b022e2f0b18d8220510f5/UnPack/1/Bcsv/SpNpcParam.csv) at the pinned revision: 74 source rows, 72 distinct values of hash_48EF0398 (ResName). The current six missing image identities cover seven original source rows.

| ResName | Source row | hash_71BF253B | hash_41977699 | Same 71BF253B peer |
|---|---:|---:|---:|---|
| NpcSpCmlB | 67 | 377 | 122 | row 7 NpcSpCml |
| NpcSpGstB | 60 | 415 | 60 | row 52 NpcSpGstA |
| NpcSpOtgA | 53 | 416 | 53 | row 66 NpcSpOtgB |
| NpcSpOtgB | 66 | 416 | 53 | row 53 NpcSpOtgA |
| NpcSpPgeB | 68 | 14611 | 123 | row 27 NpcSpPge |
| NpcSpTkk | 8 | 378 | 8 | none |
| NpcSpTkk | 61 | 423 | 61 | none |

Field 71BF253B is deliberately left unnamed here. Equality is a candidate peer signal, not evidence of model or icon selection.

[CNzh keyword dictionary](https://github.com/969981/ACNH_Resources/blob/8070bdffdaf57066e76b022e2f0b18d8220510f5/e10617820db06889e1638499478da0de_NCA/1/VTrigDict/CNzh_keyword.csv) contains tkkA (K.K.) and tkkB (DJ KK) as separate labels. It also contains cml, gstA, gstB, otg and pge. A keyword label alone does not establish a source-row assignment.

[Historical linkage](https://github.com/969981/ACNH_Resources/blob/8070bdffdaf57066e76b022e2f0b18d8220510f5/assets/evidence/rom-items/unmatched-native-linkage.csv) records these candidate source paths and historical PNG hashes:

- Layout_NpcBromide_NpcSpOtg.Nin_NX_NVN.zs: 7715036a8e03a7daf68870ba3742fcdb6aecca1a648ee0ace5942b3476da0413
- Layout_NpcBromide_NpcSpTkkA.Nin_NX_NVN.zs: 7e650757a460161159b90a610ede603f7b1d1f9751333924cbfe11e5ef4312c7
- Layout_NpcBromide_NpcSpTkkB.Nin_NX_NVN.zs: c8479b13e1d56879c3f99cee9c2443e4cefd930bdd41a8795c0d394559b1fc72

Those records are explicitly pending original-source verification. No image is promoted.

## Required next evidence

1. Recover source-row Label from actual BCSV bytes (hash_2F1B930D, not the empty legacy CSV column). Preserve (source_table, source_index), not only ResName.
2. Enumerate exact original archive stems for ResName, Label and explicit peer candidates; verify blob identity and parse actual BRTI names.
3. Compare historical PNG digest and independently decoded original pixels.
4. Keep source-row portrait alternatives separate where ResName is shared; do not silently choose a default portrait.
5. Retain immutable catalog; only publish separately proven derived evidence. No change to the current 483/489 NPC association count.

Current scope: static source-row and historical evidence audit only; runtime image selection remains unverified.

## V2 actual binary readback

Pinned original BCSV: `e10617820db06889e1638499478da0de_NCA/1/Bcsv/SpNpcParam.bcsv`, Git blob `93566eb89ac67bbc413670584946e0cbe0561315`, 15,372 bytes. Retrieved in base64 and decoded directly; header contains 74 rows, 204-byte records, 31 columns, first row at 276. Field descriptors confirm 71BF253B at 36, 2F1B930D at 120, 48EF0398 at 132. The pinned upstream metadata/villager-field-dictionary.csv names 71BF253B as BromideItemID s16 and the other two as Label string8 and ResName string64.

| Row | ResName | Actual Label | Raw Label hex | BromideItemID |
|---:|---|---|---|---:|
| 67 | NpcSpCmlB | cmlB | 636d6c4200000000 | 377 |
| 60 | NpcSpGstB | gstB | 6773744200000000 | 415 |
| 53 | NpcSpOtgA | otg | 6f74670000000000 | 416 |
| 66 | NpcSpOtgB | otgB | 6f74674200000000 | 416 |
| 68 | NpcSpPgeB | pgeB | 7067654200000000 | 14611 |
| 8 | NpcSpTkk | tkkA | 746b6b4100000000 | 378 |
| 61 | NpcSpTkk | tkkB | 746b6b4200000000 | 423 |

All 74 labels are unique. The five non-Tkk gaps share explicit BromideItemID values with other rows. This is static photo-item association evidence, not proof of a runtime icon choice. No thumbnail promotion.
