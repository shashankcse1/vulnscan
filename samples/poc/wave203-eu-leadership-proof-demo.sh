#!/usr/bin/env bash
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=(); [[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 203 leadership proof @ ${BASE} =="
curl -sS "${BASE}/api/v1/compliance/eu/proof" "${HDR[@]}" \
  | jq '(.euProof//.)|{compositeScorePercent,grade,pathCompletionPercent,articleCoveragePercent,airGapFreshnessStatus,msspIsolationPass,gapCount}'
