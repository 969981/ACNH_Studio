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

## Round 2: dependency alignment and actual WebView smoke

First desktop CI 46578469393 compiled the React frontend and Rust session and passed both real SQLite/path tests on each OS. Tauri CLI rejected the version mismatch (Rust 2.13.0 vs npm API 2.8.0). Pin the tested Rust crate and tauri-build versions, align npm API to 2.13.0. Rebuild and resolve actual package versions in CI. Lockfiles are exported even if later steps fail. A debug-only opt-in smoke mode launches the built executable (Xvfb on Linux), verifies the React shell mounts, performs real catalog IPC calls, decodes both 1024px derived previews in the WebView and rejects traversal; exit code and explicit PASS marker are required. Release builds cannot enter smoke mode. The bounded variant thumbnail strip loads up to 12 images per group; original and derived evidence remain labelled. No actual window smoke pass or installer is claimed before CI returns.

## Round 3: reproducible portable desktop release

Windows and Linux both passed the real WebView IPC smoke on 46579587333 (React mounted, item/NPC/recipe query, two verified 1024px preview decodes, traversal rejected). Debug artifacts are available from that run. The two generated Cargo.lock files are byte-identical (SHA256 65e990f24337f065c15574af01d2c0b7d1b13e591a28f7c70cc0e21f7e878e4f). The npm lockfiles are identical after LF normalization (SHA256 0c04bdc1e0ce594e62a29042f3cd8a4589a04ec6f0bc4016982f78e9d7831583). CI verifies these exact artifacts, builds with npm ci and cargo --locked, repeats the real WebView smoke, and builds an optimized unsigned Windows portable EXE with a SHA256 manifest. Only after the matrix succeeds does the workflow commit the verified locks to the PR head without force-push. Later runs use committed locks. The portable binary requires external resources and WebView2; the optimized binary is not independently window-tested yet.

## Committed lockfile builds

Run 46580867648 successfully built the locked debug desktop on both platforms, passed real WebView smoke, and produced Windows portable SHA256 d993746beb49d6289748587e79d633d41030a68158a3eacca615ca3e2d0ee9e6. Its verified lockfiles were committed in 1ab7f9e. The follow-up bot-triggered checks require action without jobs. Now remove the one-time artifact bootstrap and branch-writing job; require both committed lockfiles directly in the build checkout. This avoids dependency on expiring artifacts and recursive bot commits. Fresh checks of this workflow are required before merge.

## Thumbnail browser candidate

The independent thumbnail branch adds a Rust session index built in two bulk SQL reads: prefer exact native variant display sources, then verified derived previews, then exact-stem candidate images whose historical PNG digest agrees with the fresh source. Filename matches are explicitly NOT native item binding. NPC thumbnails use exact identity evidence. The desktop-only browser page IPC decorates bounded list pages without changing the existing seven-route Python/Rust JSON contract. The React grid loads images on intersection, coalesces duplicate requests, allows at most four active IPC loads, and uses a session-local 256-entry / 32-Mi-character LRU of already verified data URIs. Reset clears cache on catalog switch; the native layer still checks each uncached image SHA and path. List mode stays available. New test assertions cover thumbnail indexing, preview labels, cache reuse and path policy; performance and coverage counts require CI evidence. This is bounded paginated lazy loading, not yet a full virtualized list.

The thumbnail branch passed locked Windows/Linux builds and real WebView smoke in run 46581512867, including coalesced image cache and preview provenance. Merge the committed lockfile baseline and rerun without relying on historical artifacts.

## Virtual browser candidate

The continuous view uses a fixed-height virtual viewport, full result-count scrollbar, 100-row page requests and eight-page target cache with visible-window overscan. Only the visible window and overscan are mounted; ordinary 50-row pagination remains available. Session/filter/view changes remount the virtual view and discard stale responses. Thumbnail coverage is calculated from the actual Rust session index and distinguishes original layout, derived preview, filename candidate, and missing association; it is not a claim that every PNG exists on a local disk. The debug WebView smoke mounts the virtual component, checks the first and last real item and bounded DOM, and reports the full coverage partition. No new dependencies. Actual CI required before merge.

Virtual browser CI 46585932658 passed Windows and Linux native WebView smoke, including first and last item load and bounded DOM. Both reported 9,166/11,178 item thumbnails (1,261 native layout, 1 derived, 7,904 stem candidates, 2,012 missing), and 483/489 exact NPC associations. These are association counts, not full file verification. Windows optimized EXE was built with SHA256 3728f8314c86bd842f1424386f34fc18b94193826c779469cc7020ce67f2a51b. Merge the accepted page-first baseline for joint regression.

## Desktop hybrid search integration candidate

The hybrid cache passed Windows/Linux parity (96 query comparisons, identical cache SHA256). Windows cold/warm 14519.66/56.37 ms, Linux 9263.52/65.05 ms. The desktop now owns a session-local hybrid index with a cloned immutable Catalog descriptor and a mutex around the SQLite connection. After opening a verified catalog, a blocking worker initializes the cache without blocking the basic browser. Pending, busy or failed index queries use the reference route; only item search uses the index, and response JSON is unchanged. The worker owns its original session, so catalog switching cannot install its index into another session. The status IPC reports readiness; the UI polls only until a terminal state. Tests compare decorated responses before/after activation, verify short/trigram dispatch and warm cache reuse, and require actual WebView readiness and identical pages. CI has not yet validated this integration. No new dependencies or release database change.
