# ACNH Studio resource pipeline

Obsidian vault: open `docs/` as a vault and start with [00-Home](docs/00-Home.md). Original Markdown reference snapshots are preserved.

Source: [ACNH_Resources 3.0.3](https://github.com/969981/ACNH_Resources/tree/48f6c579c52ad3a4fe1d12957b0e3060f2244d76), pinned by commit. See [original archive](docs/STUDIO_ORIGINAL_RESOURCES.md) and [upstream technical reference](docs/ACNH_RESOURCE_UPGRADE_GUIDE.md).

The main branch now includes the audited ACNH 3.0.3 static resource catalog V1.3, eleven integrated resource branches and the original/converted manifests. See [static release scope](docs/Static-Resource-Release.md). The two parasol previews are derived, not verified native composite icons; full geometry and runtime remain unverified.

Windows:

```powershell
python -m pip install -r Scripts/requirements.txt -r Scripts/requirements-media.txt
.\Scripts\Convert-StudioResources.ps1 -Output D:/ACNH_Studio_Output -Wimgt D:/tools/wimgt.exe -Cache D:/ACNH_Cache
# Metadata-only mode (explicitly incomplete image coverage)
.\Scripts\Convert-StudioResources.ps1 -Output D:/ACNH_Studio_Data -SkipImages
```

Outputs include BCSV CSV/JSON, unpacked message and BYML data, seven-table native SQLite, locale JSON and image PNG/cache reports. Unknown fields are not assigned guessed names. The upstream guide also describes historical tools not yet ported to Studio; the executable Studio entry is the wrapper above. All conversion stages are independent of the original source and output publication is not automatic.

Game assets are not covered by a software license; only use or distribute resources you have rights to.

Local read-only catalog API: [Catalog Query API V1](docs/Catalog-Query-API.md).
