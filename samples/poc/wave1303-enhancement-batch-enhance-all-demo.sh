#!/usr/bin/env bash
# Wave 1303 — Batch enhance-all for E0001–E8000 niche cues
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 1303 Enhancement batch enhance-all (8000) @ ${BASE} =="

curl -sS -X POST "${BASE}/api/v1/enhancements/batch/status" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.enhancementBatchStatus|{wave,passed,catalogCount,allComplete,deepenRegistrarBatches}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/enhancements/batch/enhance-all" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"from":1,"to":8000,"batchSize":250}' \
  | jq '.enhancementBatchEnhanceAll|{wave,passed,batchCount,enhancedCount,failedBatches,expected}' 2>/dev/null || true

echo "== done =="
