# ACNH Studio resource pipeline

Obsidian vault: open `docs/` as a vault and start with [00-Home](docs/00-Home.md). Original Markdown reference snapshots are preserved.

Source: [ACNH_Resources 3.0.3](https://github.com/969981/ACNH_Resources/tree/48f6c579c52ad3a4fe1d12957b0e3060f2244d76), pinned by commit. See [original archive](docs/STUDIO_ORIGINAL_RESOURCES.md) and [upstream technical reference](docs/ACNH_RESOURCE_UPGRADE_GUIDE.md).

The main branch contains parsers, the Obsidian knowledge base and selected verified decoded data. Historical converted files (actual PNG/CSV/JSON/SQLite and supporting evidence) are being archived to `resource/converted-3.0.3`; its complete manifest is required before claiming archive completion. Original bytes are imported into the separate `resource/acnh-3.0.3` branch in verified batches; only its final complete manifest establishes full coverage. Combine the two branches after verification to run locally. Neither a queued workflow nor an incomplete branch is a release.

Windows:

```powershell
python -m pip install -r Scripts/requirements.txt -r Scripts/requirements-media.txt
.\Scripts\Convert-StudioResources.ps1 -Output D:/ACNH_Studio_Output -Wimgt D:/tools/wimgt.exe -Cache D:/ACNH_Cache
# Metadata-only mode (explicitly incomplete image coverage)
.\Scripts\Convert-StudioResources.ps1 -Output D:/ACNH_Studio_Data -SkipImages
```

Outputs include BCSV CSV/JSON, unpacked message and BYML data, seven-table native SQLite, locale JSON and image PNG/cache reports. Unknown fields are not assigned guessed names. The upstream guide also describes historical tools not yet ported to Studio; the executable Studio entry is the wrapper above. All conversion stages are independent of the original source and output publication is not automatic.

Game assets are not covered by a software license; only use or distribute resources you have rights to.
