#!/usr/bin/env bash
# Wave 137 — Signed auditor evidence capsules lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 137 signed evidence capsules → ${BASE} =="

echo "-- Ensure signing key"
curl -sS -X POST "${BASE}/api/v1/compliance/capsules/keys/ensure" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{}' \
  | jq '{keyId,alg,created,cue}' 2>/dev/null || true

echo "-- Sync lab capsules (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/capsules/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,sealed,cue}' 2>/dev/null || true

echo "-- Seal EU readiness capsule"
SEAL=$(curl -sS -X POST "${BASE}/api/v1/compliance/capsules/seal" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"capsuleType":"EU_READINESS","dryRun":false}')
echo "${SEAL}" | jq '{sealed,capsuleType,payloadHash,signatureAlg,publicKeyId,cue}' 2>/dev/null || true
CAP_ID=$(echo "${SEAL}" | jq -r '.capsules.id // .id // empty' 2>/dev/null || true)
if [[ -z "${CAP_ID:-}" ]]; then
  CAP_ID=$(curl -sS "${BASE}/api/v1/compliance/capsules?status=SEALED&limit=1" "${HDR[@]}" \
    | jq -r '.capsules.items[0].id // empty' 2>/dev/null || true)
fi

if [[ -n "${CAP_ID:-}" ]]; then
  echo "-- Verify capsule ${CAP_ID}"
  curl -sS -X POST "${BASE}/api/v1/compliance/capsules/verify" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"capsuleId\":\"${CAP_ID}\"}" \
    | jq '{valid,payloadHash,signatureAlg,cue}' 2>/dev/null || true

  echo "-- Sneakernet export"
  curl -sS "${BASE}/api/v1/compliance/capsules/${CAP_ID}/export" "${HDR[@]}" \
    | jq '{format,payloadHash,publicKeyId,signatureAlg,cue}' 2>/dev/null || true
fi

echo "-- Pull-mapped FULL capsule"
curl -sS -X POST "${BASE}/api/v1/compliance/capsules/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false}' \
  | jq '{key:(.capsules.key//.key)|{keyId,alg},seal:(.capsules.seal//.seal)|{sealed,capsuleType},cue}' 2>/dev/null || true

echo "-- Readiness + summary"
curl -sS "${BASE}/api/v1/compliance/capsules/readiness" "${HDR[@]}" \
  | jq '{keysActive,sealedCount,lastSealedAt,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/capsules/summary" "${HDR[@]}" \
  | jq '{total,sealed,activeKey,wave,cue}' 2>/dev/null || true

echo "OK — Wave 137 signed evidence capsules lite (not eIDAS qualified / not Notary/TSA / not Stella Ops clone)"
echo "UI: Settings → Seal evidence capsule / Verify capsule"
echo "Env: VULNSCAN_EVIDENCE_SIGNING_KEY (optional HMAC secret)"
