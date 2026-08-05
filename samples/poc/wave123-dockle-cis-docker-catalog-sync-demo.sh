#!/usr/bin/env bash
# Wave 123 — Dockle CIS Docker image best-practice catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 123 Dockle CIS Docker catalog sync → ${BASE} =="

echo "-- Sync benchmarks + checks (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/dockle/benchmarks/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/dockle/checks/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Benchmarks"
curl -sS "${BASE}/api/v1/integrations/dockle/benchmarks?q=dockle" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,benchmarkType,benchmarkVersion,checkCount})}' 2>/dev/null || true

BENCH_ID=$(curl -sS "${BASE}/api/v1/integrations/dockle/benchmarks?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${BENCH_ID:-}" ]]; then
  echo "-- Bind first benchmark"
  curl -sS -X POST "${BASE}/api/v1/integrations/dockle/benchmarks/${BENCH_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Checks + pull-mapped into dockle_check_cache"
curl -sS "${BASE}/api/v1/integrations/dockle/checks?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({checkId,tags,severity,title})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/dockle/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/dockle/cache/lookup?checkId=CIS-DI-0001" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({checkId,severity,title})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/dockle/benchmarks/summary" "${HDR[@]}" \
  | jq '{benchmarks,checks,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 123 Dockle CIS Docker catalog lite (not Dockle Cloud / Aqua commercial CIS Docker SaaS)"
echo "UI: Settings → Sync Dockle / Dockle pull-mapped"
echo "Also: BuiltinContainerEngine CIS-DI / root-user findings enrich from dockle_check_cache when pulled"
