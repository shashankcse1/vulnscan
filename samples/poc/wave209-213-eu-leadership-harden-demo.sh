#!/usr/bin/env bash
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
ROLE="${PROOF_ROLE:-manufacturer}"

echo "== Waves 209–213 EU leadership harden @ ${BASE} =="

echo "-- 209 article hashes --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/articles/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false,"forceSeed":true}' >/dev/null
curl -sS "${BASE}/api/v1/compliance/eu/articles/summary" "${HDR[@]}" \
  | jq '(.euArticles//.)|{bindingsPresent,bindingsHashed,bindingsUnhashedPresent,bindingsGap}'

echo "-- 210 trust roots + transfer receipt --"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/trust-roots/pin-session" "${HDR[@]}" \
  | jq '{keyId,registered,manifestHash}'
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/transfer-receipts" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false,"forceExport":true}' \
  | jq '{recorded,manifestHash,status}'

echo "-- 212 isolation drill --"
curl -sS -X POST "${BASE}/api/v1/mssp/portal/isolation-drill" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false}' \
  | jq '(.msspPortal//.)|{pass,checksPassed,checksTotal,checks}'

echo "-- 213 reference acceptance --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/proof/reference-acceptance" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"dryRun\":false,\"role\":\"${ROLE}\",\"runIsolationDrill\":false}" \
  | jq '(.euProof//.)|{wave,role,pass,gatePass,pathCompletionPercent,bindingsHashed,airGapFreshnessStatus,msspIsolationPass,failures}'
