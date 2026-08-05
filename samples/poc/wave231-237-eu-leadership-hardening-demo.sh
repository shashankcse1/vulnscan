#!/usr/bin/env bash
# Waves 231–237 — EU leadership hardening demo
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
echo "== Wave 231–237 EU leadership hardening @ ${BASE} =="

echo "-- 232 proof acceptance freshness --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/proof/reference-acceptance" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"role":"manufacturer","runIsolationDrill":false}' >/dev/null || true
curl -sS "${BASE}/api/v1/compliance/eu/proof" "${HDR[@]}" \
  | jq '(.euProof//.)|{acceptancePass,acceptanceAgeHours,acceptanceOpen,wave}'

echo "-- 236 evaluator share enrich --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/proof/evaluator-share" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"role":"manufacturer","runIsolationDrill":false}' \
  | jq '(.euProof//.)|{pass,wave,qesReturn:{available,status,hashMatch},airGapReceipt:{available,manifestHash}}'

echo "-- 234 local capsule verify (if cryptography installed) --"
TMP="$(mktemp)"
curl -sS -X POST "${BASE}/api/v1/compliance/capsules/keys/ensure" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' >/dev/null || true
SEAL="$(curl -sS -X POST "${BASE}/api/v1/compliance/capsules/seal" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"capsuleType":"EU_READINESS","dryRun":false}')"
CID="$(echo "${SEAL}" | jq -r '.capsules.id // empty')"
if [[ -n "${CID}" ]]; then
  curl -sS "${BASE}/api/v1/compliance/capsules/${CID}/export" "${HDR[@]}" \
    | jq '.capsules // .' > "${TMP}"
  (cd "${ROOT}" && ./samples/poc/capsule-verify.sh --local "${TMP}") || echo "(local verify skipped — pip install cryptography)"
fi

echo "-- 237 honest gaps EU rows --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]? | select(.code|test("ENISA|EIDAS|MSSP_SAAS|OFFLINE|NOTIFIED"))] | map(.code)' 2>/dev/null || true

echo "-- 231 role cues --"
for role in manufacturer mssp dora-fi; do
  curl -sS "${BASE}/api/v1/compliance/eu/path/status?role=${role}" "${HDR[@]}" \
    | jq -c --arg r "$role" '(.euPath//.)|{role:$r,nextAction}' 2>/dev/null || true
done

echo "OK — Waves 231–237 hardening demo finished"
