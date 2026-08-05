#!/usr/bin/env bash
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=(); [[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 202 reference export @ ${BASE} =="
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/reference-export" "${HDR[@]}" \
  | jq '(.euPath//.)|{format,wave,grade,completedSteps,disclaimer}'
