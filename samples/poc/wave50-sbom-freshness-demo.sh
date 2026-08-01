#!/usr/bin/env bash
# Wave 50 — SBOM freshness ops: inventory, stale, reeval-stale, compare
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 50 SBOM freshness → ${BASE} =="

echo "-- Ensure policy maxSbomAgeDays"
curl -sS -X PUT "${BASE}/api/v1/analysis/policy" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"maxCritical":99,"maxHigh":99,"maxSbomAgeDays":30}' \
  | jq '{maxSbomAgeDays,cue}' 2>/dev/null || true

echo "-- Freshness overview"
curl -sS "${BASE}/api/v1/sboms/freshness?limit=20" "${HDR[@]}" \
  | jq '{maxSbomAgeDays,count,stale,fresh,neverReeval,sample:(.items[0]//null)|{id,target,ageDays,freshness},cue}' 2>/dev/null || true

echo "-- Stale list"
curl -sS "${BASE}/api/v1/sboms/stale?limit=10" "${HDR[@]}" \
  | jq '{count,items:[.items[]?|{id,target,ageDays}],cue}' 2>/dev/null || true

SID=$(curl -sS "${BASE}/api/v1/sboms?limit=1" "${HDR[@]}" | jq -r '.[0].id // empty' 2>/dev/null || true)
if [[ -n "${SID}" ]]; then
  echo "-- One freshness + compare sbomId=$SID"
  curl -sS "${BASE}/api/v1/sboms/${SID}/freshness" "${HDR[@]}" \
    | jq '{id,ageDays,freshness,sbomStale,policyPassed,cue}' 2>/dev/null || true
  curl -sS -X POST "${BASE}/api/v1/sboms/${SID}/reeval/compare" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '{addedCount,removedCount,beforeCount,afterCount,cue}' 2>/dev/null || true
fi

echo "-- Re-eval stale"
curl -sS -X POST "${BASE}/api/v1/sboms/reeval-stale?limit=5" "${HDR[@]}" \
  | jq '{reevaluated,osvFindings,cue}' 2>/dev/null || true

echo "OK — Wave 50 SBOM freshness ops"
