# ACNH Studio 3.0.3 static resource release V1.3

[[Resource-Integration-Audit]] · [[06-Image-Conversion]] · [[07-Database-Exports]] · [[09-Verification]]

## Release scope

- 32,626 / 32,626 original layout image sources decoded and mapped; 419 independently decoded PNGs supplement the 32,207 historical byte-equal sources. Strict historical equivalence remains false for sources with no historical counterpart.
- 56 extra upstream PNG references were verified and archived at their exact paths; their native source binding remains unproven. They are not counted as original layout icons.
- 13,054 ordinary variants have exact native Layout/PNG evidence. The remaining 14735:0:0 and 14735:1:0 have checksum-pinned upstream 1024px Blender display previews, not native composite icons. Thus display coverage is 13,056 / 13,056, native icon coverage is not 100%.
- No full furniture model, room geometry, native runtime or SKU acceptance claim. The general publication_ready flag remains false; the static catalog scope gate is true.

Verified sources: [image closure](https://github.com/969981/ACNH_Studio/actions/runs/46562155116), [56 PNG references and parasol sources](https://github.com/969981/ACNH_Studio/actions/runs/46563603923), [upstream V5.3 preview](https://github.com/969981/ACNH_Resources/actions/runs/46365146860), [static release V1.3](https://github.com/969981/ACNH_Studio/actions/runs/46564132296). The archived static release manifest is pinned at 6e4606bd26029abd8cb63df1ecf59e39f0adfbae.

## Final integration

[prepare_release_integration.py](../Scripts/prepare_release_integration.py) performs an exact three-way file merge of the PR and main, unions eleven pinned resource branches, rejects different objects at the same path and case-fold conflicts, verifies original/converted manifest entries, fresh image supplement, extra PNG and model source identities, V1.3 SQLite and preview hashes. It constructs a candidate tree and commit without overwriting main. The candidate branch and report require CI success before merging PR #1. The full historical comparator is still available for manual replay, but final static scope publication uses the supplemental evidence and derived-preview distinction rather than requiring nonexistent historical counterparts.

Next scope: original composite icon reconstruction, 56 candidate native binding investigation, complete model/room geometry and runtime validation; these remain separate from the static catalog.
