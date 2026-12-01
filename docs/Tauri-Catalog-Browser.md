# ACNH Studio · Tauri Catalog Browser V0.1

[[Catalog-Query-API]] · [[Static-Resource-Release]]

The first desktop implementation is a Tauri 2 + React/TypeScript resource browser. It uses the Rust CatalogCore directly through three commands (`catalog_open`, `catalog_query`, `catalog_image`). No Python process or local HTTP port is needed. The user enters the checked-out resource repository root; the app pins the V1.3 compressed and uncompressed SHA256, verifies the manifest, extracts to app cache, and holds a read-only session. Image bytes are returned only from paths whose exact digest is stored in the accepted database; path traversal, symlink escape, oversized data, non-PNGs and mismatched hashes are rejected. Derived previews are explicitly labelled. The UI supports item/NPC/recipe tabs, 14 locales, bounded pagination, search, native metadata, variants and material details.

## Run

Use Node.js 22, Rust and Tauri system dependencies (https://v2.tauri.app/start/prerequisites/). From the repository root:

```powershell
cd apps/studio
npm install
npm run tauri dev
```

Open the root of this repository in the application. The archived database and PNGs remain external resources, not bundled into the executable. CI builds frontend and tests the Rust session against the real V1.3 database, including both parasol preview files and rejection of invalid paths, on Linux/Windows. Debug executable output is not a signed installer. Visual/UI runtime tests, full model and room geometry, pagination benchmarks and asset list thumbnail virtualization remain subsequent work. Application-level dependency lockfiles will be captured from CI, then committed and enforced.
