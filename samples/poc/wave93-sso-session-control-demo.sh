#!/usr/bin/env bash
# Wave 93 — IdP session control-plane lite (relying-party sessions — not a full IdP)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 93 SSO session control-plane → ${BASE} =="

echo "-- Seed lab session inventory"
curl -sS -X POST "${BASE}/api/v1/auth/sessions/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,checked,cue}' 2>/dev/null || true

echo "-- Active sessions (fingerprints only)"
curl -sS "${BASE}/api/v1/auth/sessions?active=true" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({subject,role,protocol,fingerprint,active})}' 2>/dev/null || true

ALICE_ID=$(curl -sS "${BASE}/api/v1/auth/sessions?active=true" "${HDR[@]}" \
  | jq -r '.items[]|select(.subject=="alice@example.com")|.id' 2>/dev/null | head -1)

if [[ -n "${ALICE_ID:-}" ]]; then
  echo "-- Admin revoke alice"
  curl -sS -X POST "${BASE}/api/v1/auth/sessions/${ALICE_ID}/revoke" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"reason":"wave93-demo-revoke"}' \
    | jq '{subject,active,revokeReason,cue}' 2>/dev/null || true
fi

echo "-- Summary + events + export"
curl -sS "${BASE}/api/v1/auth/sessions/summary" "${HDR[@]}" \
  | jq '{total,active,revoked,oidc,saml,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/auth/sessions/events?limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({eventType,subject,protocol})}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/auth/sessions/export?format=csv&limit=10" "${HDR[@]}" \
  | jq '{format,count,csv:(.csv//""|split("\n")|.[0:3])}' 2>/dev/null || true

echo "-- SSO config health"
curl -sS "${BASE}/api/v1/auth/sso" "${HDR[@]}" \
  | jq '{oidcEnabled,authCodeEnabled,samlEnabled,cue}' 2>/dev/null || true

echo "OK — Wave 93 SSO session control-plane lite (not a full OIDC IdP / user directory)"
echo "UI: Settings → Current session / SSO sessions"
