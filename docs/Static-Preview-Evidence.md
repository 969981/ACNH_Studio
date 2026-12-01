# Static preview evidence SQLite V1

[[Photo-Icon-Provenance]] · [[Catalog-Thumbnail-Gaps]] · [[Static-Resource-Release]]

STUDIO-002W / STUDIO-002X candidate stage. Build an isolated SQLite sidecar from the pinned V1.3 audit rather than mutate the release database. The upstream audit established 479 photo parents, 3,832 slots, 497 single-source exact native-name candidates and 606 distinct-PNG ambiguous items. These are input counts, not new production bindings.

- photo_preview: keyed by item ID and body index; historical path/blob plus fresh PNG and expected native name; reject any conflicting digest across all name and historical candidates.
- unique_texture_candidate: exact native name, one source, validated relative path and SHA-256 syntax; not proof of original selector behavior.
- excluded_candidate: preserve full evidence and reason; never choose an ambiguous texture by lexicographic order.
- metadata: pinned source database digest, schema and reconciliation counts.

The audit is regenerated from the immutable release database in CI. A deterministic representative path is chosen only when every candidate digest agrees. The database stores full evidence and prohibits runtime and wall-state approval flags. CI validates SQL integrity and reopens the new database. The sidecar is not connected to the production catalog API, desktop selector, SKU logic or release coverage. Real runtime selection, image-byte revalidation against archived PNGs and photo wall/floor semantics remain separate acceptance gates.

Run:
```sh
python Scripts/audit_photo_icon_provenance.py --output audit/photo-icon-provenance.json
python Scripts/build_static_preview_evidence.py --audit audit/photo-icon-provenance.json --output audit/static-preview-evidence.sqlite3
```

Actual accepted and excluded counts are reported by CI; do not assume all 3,832 pass the stronger conflict gate.

## Rust and Tauri API candidate

PR #14 real CI 46592903071 produced 3,832 accepted photo slots, 497 unique exact-name candidates and 606 excluded ambiguous items; all runtime and wall-state flags remain false. The evidence SQLite is an audit artifact, not a runtime dependency. A separate read-only Rust query derives the same rows directly from the pinned V1.3 release database, avoiding installation or trust of an externally modified sidecar. CI compares all 4,329 returned rows to the independently generated Python sidecar; missing, ambiguous or conflicting name evidence must not be promoted. Tauri uses catalog_static_preview for a separate item detail section and retains the original API and thumbnail coverage. Images still use the existing verified PNG path/digest handler; absent local PNGs must fail closed. No claims of actual WebView preview rendering or native texture binding until tested.\n
## V1.1 acceptance follow-up

CI 46600965367 passed exact Rust/Python comparison of all 4,329 accepted evidence rows (3,832 photo and 497 unique), with 606 ambiguous candidates excluded. Total test time 139.62 s includes multiple queries. Desktop CI 46600965445 failed TypeScript TS1382/TS1381 on a stray JSX brace, before native testing. The follow-up fixes the brace, uses set-based materialized joins and separate filtered equality SQL, and logs bulk and detail latency. New native smoke selects photo/unique fixtures from independently generated Python evidence, verifies archived PNG SHA256, mounts the actual item detail, changes body selector 0 to 7, decodes photo and unique images, and verifies ambiguous exclusions. Missing original PNG bytes fail the fixture gate; no fake pixels. The ambiguity audit classifies all 606 by actual source directory, exact name fields and decoded RGBA digest; it never promotes a source. Actual follow-up CI is required before claiming performance, preview rendering, or any new resolution.\n