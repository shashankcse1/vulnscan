#!/usr/bin/env bash
# Wave 92 — Sigstore/SLSA provenance control-plane deepen lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 92 Sigstore provenance → ${BASE} =="

echo "-- Sync lab attestation catalog (trusted / untrusted / mismatch)"
curl -sS -X POST "${BASE}/api/v1/supply-chain/sigstore/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,checked,cue}' 2>/dev/null || true

echo "-- Catalog"
curl -sS "${BASE}/api/v1/supply-chain/sigstore/catalog" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,builderId,bound,lastPassed})}' 2>/dev/null || true

TRUSTED_ID=$(curl -sS "${BASE}/api/v1/supply-chain/sigstore/catalog" "${HDR[@]}" \
  | jq -r '.items[]|select(.name=="trusted-gha")|.id' 2>/dev/null | head -1)
UNTRUSTED_ID=$(curl -sS "${BASE}/api/v1/supply-chain/sigstore/catalog" "${HDR[@]}" \
  | jq -r '.items[]|select(.name=="untrusted-builder")|.id' 2>/dev/null | head -1)

if [[ -n "${TRUSTED_ID:-}" ]]; then
  echo "-- Bind trusted-gha"
  curl -sS -X POST "${BASE}/api/v1/supply-chain/sigstore/catalog/${TRUSTED_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,bound,applicationId,cue}' 2>/dev/null || true

  echo "-- Evaluate trusted (expect pass)"
  curl -sS -X POST "${BASE}/api/v1/supply-chain/sigstore/catalog/${TRUSTED_ID}/evaluate" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{}' \
    | jq '{passed,name,verificationId,cue}' 2>/dev/null || true
fi

if [[ -n "${UNTRUSTED_ID:-}" ]]; then
  echo "-- Evaluate untrusted-builder (expect fail)"
  curl -sS -X POST "${BASE}/api/v1/supply-chain/sigstore/catalog/${UNTRUSTED_ID}/evaluate" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{}' \
    | jq '{passed,violations,cue}' 2>/dev/null || true
fi

echo "-- Evaluations + summary + export"
curl -sS "${BASE}/api/v1/supply-chain/sigstore/evaluations?limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({passed,violationCount,digest:(.digest//""|.[0:12])})}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/supply-chain/sigstore/summary" "${HDR[@]}" \
  | jq '{attestations,bound,verificationRuns,lastPassed,lastFailed,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/supply-chain/sigstore/export?format=csv&limit=10" "${HDR[@]}" \
  | jq '{format,count,csv:(.csv//""|split("\n")|.[0:3])}' 2>/dev/null || true

echo "OK — Wave 92 Sigstore provenance control-plane lite (not Rekor/Fulcio/TUF reference verifier)"
echo "UI: Settings → Sync Sigstore catalog / Sigstore export"
