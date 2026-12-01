# Catalog Query API V1

[[Static-Resource-Release]] · [[07-Database-Exports]] · [[00-Home]]

Read-only Python reference service for ACNH Studio's archived SQLite V1.3. It validates compressed and uncompressed SHA256 from the accepted manifest, extracts to a content-addressed local cache, opens the DB read-only, binds every query parameter, and listens only on loopback. This is a local development/reference API, not a production server or Tauri implementation.

```powershell
python -m pip install zstandard==0.25.0
python Scripts/catalog_api.py --port 8765
```

Routes: GET /v1/catalog, /v1/items, /v1/items/{id}, /v1/npcs, /v1/npcs/{res_name}, /v1/recipes, /v1/recipes/{id}. List queries accept locale (14 regions), q, limit (1–200), offset; items accept kind (base kind). Returns exact locale evidence status; no invented name fallback. Variant images preserve native versus derived preview flags. Image candidates are not asserted as native binding. No generic SQL, writes or image file serving. Future Rust query core and Tauri IPC should preserve this contract; geometry, runtime and native composite icons remain unverified.

CI runs against the actual pinned V1.3 SQLite on Windows and Linux. No full data re-decode is required.
