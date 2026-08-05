#!/usr/bin/env bash
# Waves 252–258 — EU leadership polish (acceptance refresh · week-ops close · threshold parity)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 252–258 EU leadership polish @ ${BASE} =="

echo "-- 253 proof ops wave labels --"
curl -sS "${BASE}/api/v1/compliance/eu/proof/summary" "${HDR[@]}" \
  | jq '(.euProof//.)|{wave,opsWave,acceptanceOpen,qesReturn:{available,status}}'
curl -sS "${BASE}/api/v1/compliance/eu/proof/readiness" "${HDR[@]}" \
  | jq '(.euProof//.)|{wave,snapshotCount,canSeal}'

echo "-- 255 MSSP drill age --"
curl -sS "${BASE}/api/v1/mssp/portal/isolation-drill/latest" "${HDR[@]}" \
  | jq '(.msspPortal//.)|{available,pass,ageHours,drillOpen}'

echo "-- 256 week-ops close (dry-run) --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/week-ops-close" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"role":"manufacturer"}' \
  | jq '(.euPath//.)|{wave,dryRun,pass,isolation:{pass,available},acceptance:{pass},share:{pass,wave}}'

echo "-- 257 gate thresholds (3 roles) --"
for role in manufacturer mssp dora-fi; do
  curl -sS "${BASE}/api/v1/compliance/eu/proof/gate?role=${role}" "${HDR[@]}" \
    | jq -c --arg r "$role" '(.euProof//.)|{role:$r,wave,thresholds:{requireAcceptanceFresh,requireAirGapReceipt,minGrade}}'
done

echo "-- 258 QES + proof board --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/qes-handoff/prepare" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false}' \
  | jq -c '(.euQesHandoff//.)|{id,status,wave}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/eu/proof" "${HDR[@]}" \
  | jq '(.euProof//.)|{wave,qesReturn:{available,status},airGapReceipt:{available}}'

echo "== Wave 252–258 polish demo done =="
