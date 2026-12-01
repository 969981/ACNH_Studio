# Catalog Query API V1

[[Static-Resource-Release]] · [[07-Database-Exports]] · [[00-Home]]

Read-only Python reference service for ACNH Studio's archived SQLite V1.3. It validates compressed and uncompressed SHA256 from the accepted manifest, extracts to a content-addressed local cache, opens the DB read-only, binds every query parameter, and listens only on loopback. This is a local development/reference API, not a production server or Tauri implementation.

```powershell
python -m pip install zstandard==0.25.0
python Scripts/catalog_api.py --port 8765
```

Routes: GET /v1/catalog, /v1/items, /v1/items/{id}, /v1/npcs, /v1/npcs/{res_name}, /v1/recipes, /v1/recipes/{id}. List queries accept locale (14 regions), q, limit (1–200), offset; items accept kind (base kind). Returns exact locale evidence status; no invented name fallback. Variant images preserve native versus derived preview flags. Image candidates are not asserted as native binding. No generic SQL, writes or image file serving. Future Rust query core and Tauri IPC should preserve this contract; geometry, runtime and native composite icons remain unverified.

CI runs against the actual pinned V1.3 SQLite on Windows and Linux. No full data re-decode is required.

## Rust query core

`crates/catalog-core` is a transport-independent Rust library with a small JSON CLI. It opens the same decompressed verified SQLite read-only. `Scripts/check_catalog_parity.py` runs 24 real database queries comparing Python and Rust JSON results, including all 14 locales and both special preview variants. OpenAPI 3.1 route and pagination definitions are in `api/catalog.openapi.json`; response objects are intentionally extensible. No Tauri executable or production HTTP server yet. Cargo lockfile generation and full CI remain required.

## Round 3

The first Rust build passed on Windows/Linux; parity initially failed because the in-process Python catalog returned a tuple of locales while the Rust JSON result was an array. Normalize API values to JSON types and compare wire JSON. Batch CLI verifies the database once and serves NDJSON requests, avoiding per-query rehash/process startup. The expanded parity suite checks 29 valid cases and five rejected cases, reports precise nested differences and separates timing scopes. CI exports Cargo.lock for later pinning.

## Reproducible dependencies

Windows and Linux lock artifacts from run 46570831052 are byte-identical (SHA256 78cf073c9b434425ff75ef4f260925fd9625802b4da1803bf365f57f8d2eb229). The committed Cargo.lock is that exact artifact; Rust CI uses --locked. 29 valid + 5 invalid requests passed per platform in the preceding round.
