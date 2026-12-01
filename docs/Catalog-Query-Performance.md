# Catalog Query Performance V1

[[Catalog-Query-API]] · [[Static-Resource-Release]]

This independent benchmark compares the accepted V1.3 SQLite against an indexed temporary copy. It validates the original release hash, never edits the released database, adds candidate indexes only where the existing nonpartial indexes do not already cover the requested prefix, checks integrity and foreign keys, and uses the exact same production reference query logic. 32 cases cover item pages, Chinese/Japanese/English substring search, numeric search, literal wildcards, category filter, variant-heavy details, NPC and recipe queries, all 14 locales. Each case is warmed and executed seven times per snapshot in alternating order. All JSON responses must match exactly before timing can be interpreted. Reports include median/p95, file size overhead, build cost, SQL EXPLAIN QUERY PLAN and source/temporary database SHA256.

No performance improvement is asserted until actual CI returns. B-tree indexes cannot generally accelerate arbitrary leading-wildcard LIKE queries. Full-text search and immutable production index publication are separate work; the benchmark's modified manifest is temporary and is not distributed as a release or app cache.

```powershell
python -m pip install zstandard==0.25.0
python Scripts/benchmark_catalog_queries.py --repeat 7 --output benchmark/catalog-query-performance.json
```

Timing includes a per-request SQLite connection, excludes startup hash/decompression and WebView/IPC. Compare only within each CI host, not Windows versus Linux as hardware-normalized results.

## V1 results and V2 page-first experiment

[Run 46581955343](https://github.com/969981/ACNH_Studio/actions/runs/46581955343) passed 960 exact response comparisons on both platforms. Nine indexes increased database size by 13,172,736 bytes. Windows first page slowed 27.302→36.935 ms, Chinese search 64.879→78.646 ms; Linux first page 14.577→17.857 ms, Chinese search 35.489→40.327 ms. NPC page improved 2.792→1.197 ms Windows and 1.905→0.809 ms Linux. Do not adopt the nine-index bundle. The new experiment checks total one-to-one joins and equivalent projected values, counts/filter/pages before capability joins, compares 27 cases and all 56 unfiltered pages (11,178 items) against the production API. No production change; both timing and equality must be checked by CI.

Linux run 46582509719: 461 exact checks passed, all 11,178 item records covered by the 56 unfiltered pages; first/middle/last page medians improved 1.655x, 1.659x, 1.655x, Chinese substring search 1.380x. Windows reached JSON report printing but failed on a non-ASCII character in the console encoding. Set Python UTF-8 mode and ASCII-safe console output while preserving UTF-8 report files; export reports even on failed jobs. No Windows performance claim until the rerun completes.

## Production query candidate

Run 46582854299 passed 461 comparisons per OS. Windows first/middle/last page improved 1.353x/1.350x/1.353x; Linux 1.548x/1.545x/1.579x. All 27 cases improved on each OS. Python and Rust now use the same page-first rewrite only for the exact V1.3 SQLite SHA256 proven to satisfy total one-to-one joins. Other accepted snapshots retain the original query; the research benchmark explicitly selects the legacy implementation as its baseline. The parity suite adds 56 full item pages and three extra search/filter cases, compares Python/Rust output and the original Python item route. This production change still requires CI. No database file is altered.
