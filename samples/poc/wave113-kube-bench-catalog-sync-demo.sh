#!/usr/bin/env bash
# Wave 113 — kube-bench CIS benchmark / control catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 113 kube-bench catalog sync → ${BASE} =="

echo "-- Sync benchmarks + controls (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/kube-bench/benchmarks/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/kube-bench/controls/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Benchmarks"
curl -sS "${BASE}/api/v1/integrations/kube-bench/benchmarks?q=cis" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,benchmarkType,benchmarkVersion,controlCount})}' 2>/dev/null || true

BENCH_ID=$(curl -sS "${BASE}/api/v1/integrations/kube-bench/benchmarks?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${BENCH_ID:-}" ]]; then
  echo "-- Bind first benchmark"
  curl -sS -X POST "${BASE}/api/v1/integrations/kube-bench/benchmarks/${BENCH_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Controls + pull-mapped into kube_bench_control_cache"
curl -sS "${BASE}/api/v1/integrations/kube-bench/controls?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({controlId,section,tags,severity,version})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/kube-bench/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/kube-bench/cache/lookup?controlId=1.1.1" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({controlId,section,severity,benchmarkVersion})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/kube-bench/benchmarks/summary" "${HDR[@]}" \
  | jq '{benchmarks,controls,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 113 kube-bench CIS catalog lite (not Aqua Enterprise / kube-bench SaaS)"
echo "UI: Settings → Sync kube-bench / kube-bench pull-mapped"
