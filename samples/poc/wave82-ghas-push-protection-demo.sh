#!/usr/bin/env bash
# Wave 82 — GHAS custom patterns + push-protection policy catalog lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 82 GHAS push protection / custom patterns → ${BASE} =="

echo "-- Sync custom patterns (forceSeed lab / live GITHUB_TOKEN + org when set)"
curl -sS -X POST "${BASE}/api/v1/ci/secret-scanning/patterns/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false,"org":"acme"}' \
  | jq '{mode,upserted,org,cue}' 2>/dev/null || true

echo "-- List patterns"
curl -sS "${BASE}/api/v1/ci/secret-scanning/patterns?limit=10" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,secretType,pushProtectionEnabled,bound})}' 2>/dev/null || true

PATTERN=$(curl -sS "${BASE}/api/v1/ci/secret-scanning/patterns?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty')
if [[ -n "$PATTERN" ]]; then
  echo "-- Bind first pattern → acme/demo"
  curl -sS -X POST "${BASE}/api/v1/ci/secret-scanning/patterns/${PATTERN}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"ownerRepo":"acme/demo","ownerOrg":"acme"}' \
    | jq '{name,ownerRepo,bound,cue}' 2>/dev/null || true
fi

echo "-- Upsert REPO push-protection policy (BLOCK)"
curl -sS -X PUT "${BASE}/api/v1/ci/secret-scanning/push-protection" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"scope":"REPO","ownerRepo":"acme/demo","mode":"BLOCK","enabled":true}' \
  | jq '{scope,ownerRepo,mode,enabled,cue}' 2>/dev/null || true

echo "-- Evaluate content with seeded secret cues (expect BLOCK)"
curl -sS -X POST "${BASE}/api/v1/ci/secret-scanning/push-protection/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"ownerRepo":"acme/demo","ownerOrg":"acme","content":"token=ACME_INTERNALTOKENVALUE1234567890"}' \
  | jq '{blocked,passed,matchCount,matches:(.matches//[])|map({patternName,redacted}),cue}' 2>/dev/null || true

echo "-- Preview clean content"
curl -sS -X POST "${BASE}/api/v1/ci/secret-scanning/push-protection/preview" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"ownerOrg":"acme","content":"no secrets here"}' \
  | jq '{preview,passed,matchCount,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/ci/secret-scanning/patterns/summary" "${HDR[@]}" \
  | jq '{patterns,enabled,pushProtectionEnabled,bound,policies,policiesEnabled,cue}' 2>/dev/null || true

echo "OK — Wave 82 GHAS custom patterns + push-protection lite (not full GHAS SaaS)"
