# Catalog FTS Trigram V1

[[Catalog-Query-Performance]] · [[Catalog-Query-API]] · [[Static-Resource-Release]]

Experimental FTS5 trigram search sidecar, independent of the immutable accepted V1.3 SQLite. The baseline is the already benchmarked page-first query, not the slower original join-first query. Index literal localized names for all 14 locales plus internal names, with item ID and locale as unindexed payload. For terms of three Unicode characters or longer, FTS produces a candidate ID set; the original escaped LIKE predicate and exact numeric ID comparison still determine results. Empty and shorter terms retain the original LIKE route. Literal quotes are escaped in a bound MATCH phrase; no user query syntax is executed.

Validation compares complete ordered matching ID sets, including deterministic name samples for every locale, and 18 API page/edge-case benchmarks (seven repetitions per snapshot). Report index construction time, storage, median/p95, full ID-set parity and page equality. Both the source and sidecar SHA256 must remain unchanged during querying. This is an experimental sidecar, not a production index: FTS tokenizer availability, short CJK query performance, measured full result parity and performance require actual Windows/Linux CI. No native image, model or runtime claims.

Run: `python Scripts/benchmark_catalog_fts.py --repeat 7 --output benchmark/catalog-fts.json`.

## First Linux result and Windows URI fix

Run 46586613448: Linux passed 193 complete ordered ID-set comparisons (32,116 matching rows across queries) and 270 page comparisons. The sidecar indexed 158,899 non-null names/internal names, took 1,326.14 ms to construct, and occupied 25,821,184 bytes. Median query speedups relative to page-first: Chinese three-character 36.42x; English chair 10.77x; Japanese longer term 16.52x; Korean 15.83x; numeric ID 37.29x; broad Ftr stem 1.61x. Short terms deliberately fall back to LIKE. Windows failed before indexing: the initial sidecar connection did not enable URI interpretation for ATTACH. Open the sidecar using a file URI and uri=True, retaining mode=ro on the attached release database. Windows performance and parity still require a rerun. No production index is published.

## Dual-platform trigram acceptance and short-keyword experiment

Run 46586844270 passed 193 full ordered ID sets and 270 page checks per platform. Windows Chinese three-character median 62.783→1.422 ms, English chair 44.400→4.365 ms, numeric ID 66.081→1.570 ms. Linux corresponding medians 41.662→0.974, 29.294→2.553, 41.037→0.989 ms. Sidecar sizes match, but SQLite versions can produce different bytes; do not require the two platform-generated SQLite file hashes to match. Add a separate one-/two-codepoint posting table (gram,locale,item_id) WITHOUT ROWID, using ASCII-only case folding consistent with SQLite LIKE and preserving non-ASCII codepoints. Query candidates with exact escaped LIKE recheck; include numeric IDs and internal names. Compare complete ordered ID sets for deterministic per-locale samples and 22 page scenarios, including literal wildcard characters and accented text. Record storage/build costs and broad short-term performance before deciding whether to publish a combined index. No production API or released database changes.
