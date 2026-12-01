# Catalog FTS Trigram V1

[[Catalog-Query-Performance]] · [[Catalog-Query-API]] · [[Static-Resource-Release]]

Experimental FTS5 trigram search sidecar, independent of the immutable accepted V1.3 SQLite. The baseline is the already benchmarked page-first query, not the slower original join-first query. Index literal localized names for all 14 locales plus internal names, with item ID and locale as unindexed payload. For terms of three Unicode characters or longer, FTS produces a candidate ID set; the original escaped LIKE predicate and exact numeric ID comparison still determine results. Empty and shorter terms retain the original LIKE route. Literal quotes are escaped in a bound MATCH phrase; no user query syntax is executed.

Validation compares complete ordered matching ID sets, including deterministic name samples for every locale, and 18 API page/edge-case benchmarks (seven repetitions per snapshot). Report index construction time, storage, median/p95, full ID-set parity and page equality. Both the source and sidecar SHA256 must remain unchanged during querying. This is an experimental sidecar, not a production index: FTS tokenizer availability, short CJK query performance, measured full result parity and performance require actual Windows/Linux CI. No native image, model or runtime claims.

Run: `python Scripts/benchmark_catalog_fts.py --repeat 7 --output benchmark/catalog-fts.json`.
