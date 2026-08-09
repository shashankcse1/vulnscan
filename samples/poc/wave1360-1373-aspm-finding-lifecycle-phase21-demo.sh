#!/usr/bin/env bash
# Waves 1360–1373 — ASPM Finding Lifecycle Phase 21
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 1360–1373 ASPM Finding Lifecycle Phase 21 @ ${BASE} =="

curl -sS -X POST "${BASE}/api/v1/compliance/aspm/parser/universal-spi" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.aspmUniversalParserSpi|{wave,passed,formats}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/aspm/fingerprint/v2" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.aspmFingerprintV2|{wave,passed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/aspm/sla/clocks" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.aspmFindingSlaClocks|{wave,passed,severity,slaDays}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/aspm/triage/playbooks" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.aspmAutoTriagePlaybooks|{wave,passed,playbooks}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/ops/aspm-lifecycle/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.aspmFindingLifecycleBoard|{wave,passed,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["TRIAGE","DEDUPE","OWNR","FSLA"],"maxGaps":999,"dryRun":true,"maxAspmLifecycleFails":999,"minAspmLifecycleSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "== done =="
