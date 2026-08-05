#!/usr/bin/env bash
# Wave 189 — Signed air-gap bundle warehouse: store, diff, rollback
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 189 signed bundle warehouse → ${BASE} =="

echo "-- Store bundle #1"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/warehouse/store" "${HDR[@]}" \
  | jq '{manifestHash,domainCount,path}' 2>/dev/null || true

echo "-- Change catalog state"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/bundle/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false,"domains":["kubescape"]}' \
  | jq '{succeeded,failed}' 2>/dev/null || true

echo "-- Store bundle #2 (becomes active)"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/warehouse/store" "${HDR[@]}" \
  | jq '{manifestHash,domainCount,path}' 2>/dev/null || true

echo "-- Warehouse list"
curl -sS "${BASE}/api/v1/integrations/airgap/warehouse/list" "${HDR[@]}" \
  | jq '{warehouseDir,count,items:[.items[]|{manifestHash,active,createdAt}]}' 2>/dev/null || true

echo "-- Diff active vs previous"
curl -sS "${BASE}/api/v1/integrations/airgap/warehouse/diff" "${HDR[@]}" \
  | jq '{activeHash,previousHash,hashChanged,domainCountDelta,rollbackAvailable}' 2>/dev/null || true

echo "-- Rollback dry-run (re-verifies the stored signature, changes nothing)"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/warehouse/rollback" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '{dryRun,verified,rolledBackTo,activeHash}' 2>/dev/null || true

echo "-- Rollback for real"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/warehouse/rollback" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false}' \
  | jq '{dryRun,verified,rolledBackTo,replacedHash,activeHash}' 2>/dev/null || true

echo "OK — Wave 189 warehouse (local filesystem retention, not a cloud blob store)"
