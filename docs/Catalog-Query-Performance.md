# Catalog Query Performance V1

[[Catalog-Query-API]] · [[Static-Resource-Release]]

This independent benchmark compares the accepted V1.3 SQLite against an indexed temporary copy. It validates the original release hash, never edits the released database, adds candidate indexes only where the existing nonpartial indexes do not already cover the requested prefix, checks integrity and foreign keys, and uses the exact same production reference query logic. 32 cases cover item pages, Chinese/Japanese/English substring search, numeric search, literal wildcards, category filter, variant-heavy details, NPC and recipe queries, all 14 locales. Each case is warmed and executed seven times per snapshot in alternating order. All JSON responses must match exactly before timing can be interpreted. Reports include median/p95, file size overhead, build cost, SQL EXPLAIN QUERY PLAN and source/temporary database SHA256.

No performance improvement is asserted until actual CI returns. B-tree indexes cannot generally accelerate arbitrary leading-wildcard LIKE queries. Full-text search and immutable production index publication are separate work; the benchmark's modified manifest is temporary and is not distributed as a release or app cache.

```powershell
python -m pip install zstandard==0.25.0
python Scripts/benchmark_catalog_queries.py --repeat 7 --output benchmark/catalog-query-performance.json
```

Timing includes a per-request SQLite connection, excludes startup hash/decompression and WebView/IPC. Compare only within each CI host, not Windows versus Linux as hardware-normalized results.
