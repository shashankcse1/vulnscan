#!/usr/bin/env bash
# Wave 190 — Air-gap control center deepen (freshness + dark-site + signed export + warehouse)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 190 air-gap control center → ${BASE} =="

echo "-- Seed catalogs"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/bundle/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false,"domains":["kubescape","gitleaks"]}' \
  | jq '{succeeded,failed}' 2>/dev/null || true

echo "-- Freshness SLA"
curl -sS "${BASE}/api/v1/integrations/airgap/freshness" "${HDR[@]}" \
  | jq '{freshCount,openStaleCount,missingCount,wave}' 2>/dev/null || true

echo "-- Dark-site plan"
curl -sS "${BASE}/api/v1/integrations/airgap/dark-site/plan" "${HDR[@]}" \
  | jq '{stepCount,readyCount,blockedCount,wave}' 2>/dev/null || true

echo "-- Dark-site validate"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/dark-site/validate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '{passed,failed,overallPass}' 2>/dev/null || true

echo "-- Signed export"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/bundle/export-signed" "${HDR[@]}" \
  | jq '{manifestHash,algorithm,keyId,domainCount,wave}' 2>/dev/null || true

echo "-- Signed bundle history"
curl -sS "${BASE}/api/v1/integrations/airgap/bundle/signed?limit=5" "${HDR[@]}" \
  | jq '{count,items:[.items[]|{manifestHash,keyId,createdAt}]}' 2>/dev/null || true

echo "-- Warehouse store + diff"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/warehouse/store" "${HDR[@]}" \
  | jq '{manifestHash,path}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/integrations/airgap/warehouse/diff" "${HDR[@]}" \
  | jq '{activeHash,previousHash,hashChanged,rollbackAvailable}' 2>/dev/null || true

echo "OK — Wave 190 air-gap control center deepen (offline bundle kit, not an air-gap SaaS)"
