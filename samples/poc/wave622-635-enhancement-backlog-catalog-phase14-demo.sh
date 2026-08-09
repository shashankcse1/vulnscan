#!/usr/bin/env bash
# Waves 622–635 — Enhancement backlog catalog Phase 14 (E0001–E2000 lite cues)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 622–635 Enhancement backlog catalog Phase 14 (2000) @ ${BASE} =="

curl -sS -X POST "${BASE}/api/v1/enhancements/catalog/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.enhancementCatalogSync|{wave,passed,count}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/enhancements/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"id":"E2000"}' \
  | jq '.enhancementEvaluate|{wave,passed,id}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/enhancements/evaluate-range" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"from":1001,"to":2000}' \
  | jq '.enhancementEvaluateRange|{wave,passed,count,expected}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/enhancements/evaluate-range" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"from":1,"to":2000}' \
  | jq '.enhancementEvaluateRange|{wave,passed,count,expected}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/enhancements/domains/rollup" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.enhancementDomainRollup|{wave,passed,domainCount}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/ops/enhancements/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"from":1,"to":2000}' \
  | jq '.enhancementBacklogBoard|{wave,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["ENH"],"maxGaps":999,"dryRun":true,"maxEnhFails":999,"minEnhSensors":1,"enhFrom":1,"enhTo":2000}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "== done =="
