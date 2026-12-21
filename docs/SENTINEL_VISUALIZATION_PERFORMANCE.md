# Sentinel traffic visualisation: performance

## Principles

1. **Aggregate in ClickHouse, never in the browser.** Every chart endpoint returns at most a few hundred points or
   cells. No endpoint streams flow records to draw a chart; the raw-records table (Flow Records) is paged at 100 rows.
2. **Resolution follows the window** (`analytics.trend_bucket`):

   | Window | Source | Bucket |
   |---|---|---|
   | ≤ 1 h | raw records | 1 min |
   | ≤ 6 h | raw records | 5 min |
   | ≤ 24 h | hourly rollups | 1 h (30 min requested, rollup granularity wins) |
   | ≤ 7 d | hourly rollups | 3 h |
   | ≤ 30 d | hourly rollups | 6 h |

   Second-level resolution is not offered: flow exports arrive on 1–60 s active timeouts, so per-second rates from
   flow data would be artefacts. Interface counters (SNMP) have their own 1-minute / 5-minute history.
3. **Bounded queries.** `query.aggregate` caps LIMIT at 500 and OFFSET at 100 000; windows are ≤ 30 days; raw records
   are read only for windows ≤ 6 hours. Top-N folding (`Other`) is done inside the query with bound arrays, so a
   matrix is at most 21 × 21 cells and a Sankey at most 16 values per column.
4. **Deduplication once.** All views share the four-level aggregation (per exporter → max across exporters → per
   bucket → per dimension), so charts never double-count a conversation reported by two exporters.
5. **Caching.** 20-second in-process cache per endpoint + filters (`analytics.cached`); React Query keeps the previous
   result while refetching (no flicker) and refetches every 60 s only for windows ≤ 1 hour.
6. **Lazy loading.** Each tab mounts only its own charts; the Traffic Map and Patterns tabs query nothing until opened.
7. **Indexes.** `flows` has bloom-filter indexes on `src_ip` / `dst_ip` (migration 24) for host-filtered charts.

## Measured locally

Embedded ClickHouse with ~3,000 synthetic records over 7 days: `/series`, `/heatmap`, `/matrix`, `/sankey` each
answer in well under a second. **Not yet measured on production volume**: run the four endpoints for 1 h, 24 h and
7 d windows after deployment and record p95 latency here before adding pre-aggregation.

## Not done yet

- Server push (SSE) for live windows: polling every 60 s is used today.
- A 1-minute rollup for windows between 1 and 6 hours: add only if raw reads exceed 2 s p95 on production.
