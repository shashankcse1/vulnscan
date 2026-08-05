#!/usr/bin/env bash
# Wave 115 — Cosign trust-policy / key catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 115 Cosign catalog sync → ${BASE} =="

echo "-- Sync policies + keys (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/cosign/policies/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/cosign/keys/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Policies"
curl -sS "${BASE}/api/v1/integrations/cosign/policies?q=cosign" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,policyType,policyVersion,keyCount})}' 2>/dev/null || true

POL_ID=$(curl -sS "${BASE}/api/v1/integrations/cosign/policies?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${POL_ID:-}" ]]; then
  echo "-- Bind first policy"
  curl -sS -X POST "${BASE}/api/v1/integrations/cosign/policies/${POL_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Keys + pull-mapped into cosign_key_cache"
curl -sS "${BASE}/api/v1/integrations/cosign/keys?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({keyId,identity,tags,severity,version})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/cosign/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/cosign/cache/lookup?keyId=gha-oidc-identity" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({keyId,identity,severity,policyVersion})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/cosign/policies/summary" "${HDR[@]}" \
  | jq '{policies,keys,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 115 Cosign trust catalog lite (not Rekor/Fulcio/TUF reference verifier)"
echo "UI: Settings → Sync Cosign / Cosign pull-mapped"
