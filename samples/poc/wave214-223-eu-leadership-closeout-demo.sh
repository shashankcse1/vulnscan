#!/usr/bin/env bash
# Waves 214–223 — EU leadership closeout demo (QES return, offline capsule verify,
# gate fidelity, week-ops drill cue, role kits, dual-host air-gap, evaluator share)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 214–223 EU leadership closeout @ ${BASE} =="

echo "-- QES prepare → mark-sent → return (Wave 214) --"
PREP="$(curl -sS -X POST "${BASE}/api/v1/compliance/eu/qes-handoff/prepare" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false}')"
PACK_ID="$(echo "${PREP}" | jq -r '.euQesHandoff.id // empty')"
CAP_HASH="$(echo "${PREP}" | jq -r '.euQesHandoff.capsuleHash // empty')"
echo "${PREP}" | jq -c '(.euQesHandoff//.)|{id,status,docCue,capsuleHash}' 2>/dev/null || true
if [[ -n "${PACK_ID}" ]]; then
  curl -sS -X POST "${BASE}/api/v1/compliance/eu/qes-handoff/${PACK_ID}/mark-sent" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{"receiptStub":"demo-sent"}' \
    | jq -c '(.euQesHandoff//.)|{status,sent,wave}' 2>/dev/null || true
  curl -sS -X POST "${BASE}/api/v1/compliance/eu/qes-handoff/${PACK_ID}/return" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"returnedHash\":\"${CAP_HASH}\",\"receiptStub\":\"demo-return\"}" \
    | jq -c '(.euQesHandoff//.)|{status,returned,hashMatch,wave}' 2>/dev/null || true
fi

echo "-- Offline capsule verify with PEM (Wave 215) --"
curl -sS -X POST "${BASE}/api/v1/compliance/capsules/keys/ensure" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' >/dev/null || true
SEAL="$(curl -sS -X POST "${BASE}/api/v1/compliance/capsules/seal" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"capsuleType":"EU_READINESS","dryRun":false}')"
CID="$(echo "${SEAL}" | jq -r '.capsules.id // empty')"
if [[ -n "${CID}" ]]; then
  EXP="$(curl -sS "${BASE}/api/v1/compliance/capsules/${CID}/export" "${HDR[@]}")"
  VERIFY_BODY="$(echo "${EXP}" | jq '{payloadHash:(.capsules.payloadHash//.payloadHash),signature:(.capsules.signature//.signature),publicKeyPem:(.capsules.publicKeyPem//.publicKeyPem)}')"
  curl -sS -X POST "${BASE}/api/v1/compliance/capsules/verify" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d "${VERIFY_BODY}" \
    | jq -c '(.capsules//.)|{valid,mode,wave}' 2>/dev/null || true
fi

echo "-- Gate fidelity manufacturer (Wave 216) --"
curl -sS "${BASE}/api/v1/compliance/eu/articles/sync" -X POST "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false,"forceSeed":true}' >/dev/null || true
curl -sS "${BASE}/api/v1/compliance/eu/proof/gate?role=manufacturer" "${HDR[@]}" \
  | jq '(.euProof//.)|{pass,failureCount,thresholds,live}' 2>/dev/null || true

echo "-- Week-ops isolation drill cue (Wave 217) --"
curl -sS -X POST "${BASE}/api/v1/mssp/portal/isolation-drill" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false}' >/dev/null || true
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/weekly-digest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '(.euPath//.)|{wave,openCounts:{isolationDrillOpen,isolationDrillAgeHours,isolationDrillPass,totalOpen}}' 2>/dev/null || true

echo "-- Dual-host air-gap deny kit (Wave 219) --"
if [[ -x samples/reference/airgap-dual-host/run-dual-host.sh ]]; then
  (cd samples/reference/airgap-dual-host && STAGING_URL="${BASE}" ./run-dual-host.sh) || true
else
  echo "(kit missing — skip)"
fi

echo "-- Evaluator share (Wave 220) --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/proof/evaluator-share" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"role":"manufacturer","runIsolationDrill":false}' \
  | jq '(.euProof//.)|{pass,acceptancePass,wave,counselExcerpt:{available,articleCount}}' 2>/dev/null || true

echo "-- Proof board bindingsHashed + drill age --"
curl -sS "${BASE}/api/v1/compliance/eu/proof" "${HDR[@]}" \
  | jq '(.euProof//.)|{grade,compositeScorePercent,bindingsHashed,msspIsolationPass,msspIsolationDrillAgeHours}'

echo "OK — Waves 214–223 closeout demo finished"
