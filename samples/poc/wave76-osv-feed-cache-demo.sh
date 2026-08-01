#!/usr/bin/env bash
# Wave 76 — OSV.dev batch query cache / feed lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 76 OSV feed cache → ${BASE} =="

echo "-- Seed offline advisories (air-gap friendly)"
curl -sS -X POST "${BASE}/api/v1/osv/cache/seed" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '{seeded,items:(.items//[])|map({ecosystem,package,version,vulnCount}),cue}' 2>/dev/null || true

echo "-- Query (expect cacheHit)"
curl -sS -X POST "${BASE}/api/v1/osv/query" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"ecosystem":"Maven","package":"org.apache.logging.log4j:log4j-core","version":"2.14.1"}' \
  | jq '{ecosystem,package,version,cacheHit,vulnCount,source,cue}' 2>/dev/null || true

echo "-- Querybatch"
curl -sS -X POST "${BASE}/api/v1/osv/querybatch" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"queries":[{"ecosystem":"npm","package":"lodash","version":"4.17.20"},{"ecosystem":"PyPI","package":"django","version":"2.2.0"}]}' \
  | jq '{count,cacheHits,cacheMisses,liveFetched,cue}' 2>/dev/null || true

echo "-- Advisory"
curl -sS "${BASE}/api/v1/osv/vulns/GHSA-jfh8-c2jp-5v3q" "${HDR[@]}" \
  | jq '{found,vulnId,severity,cacheHit,summary,cue}' 2>/dev/null || true

echo "-- Cache summary + list"
curl -sS "${BASE}/api/v1/osv/cache/summary" "${HDR[@]}" \
  | jq '{queryEntries,queryFresh,packagesWithVulns,totalHits,advisories,airGap,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/osv/cache?limit=10" "${HDR[@]}" \
  | jq '{count,total,items:(.items//[])|map({ecosystem,package,version,vulnCount,hitCount})}' 2>/dev/null || true

echo "-- Warmup (live when not air-gap; otherwise cache-only)"
curl -sS -X POST "${BASE}/api/v1/osv/cache/warmup" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"packages":[{"ecosystem":"Maven","package":"org.apache.logging.log4j:log4j-core","version":"2.14.1"}]}' \
  | jq '{warmed,cacheHits,cacheMisses,liveFetched,cue}' 2>/dev/null || true

echo "OK — Wave 76 OSV.dev querybatch + local cache (Dependency-Track peer lite; not full OSV mirror SaaS)"
echo "    CODE/SBOM scanners reuse the same OsvClient cache path"
