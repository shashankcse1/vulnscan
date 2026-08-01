#!/usr/bin/env bash
# Wave 69 — GitHub Secret Scanning alerts inbox (GHAS lite)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

OWNER_REPO="${OWNER_REPO:-acme/demo}"

echo "== Wave 69 Secret Scanning alerts inbox → ${BASE} =="

echo "-- Sync (forceSeed lab; use GITHUB_TOKEN for live secret-scanning/alerts API)"
SYNC=$(curl -sS -X POST "${BASE}/api/v1/ci/secret-scanning/alerts/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"dryRun\":false,\"forceSeed\":true,\"ownerRepo\":\"${OWNER_REPO}\",\"limit\":6}")
echo "$SYNC" | jq '{mode,checked,upserted,cue}' 2>/dev/null || true

echo "-- Inbox list (OPEN)"
LIST=$(curl -sS "${BASE}/api/v1/ci/secret-scanning/alerts?state=OPEN&limit=10" "${HDR[@]}")
echo "$LIST" | jq '{count,total,bySecretType,sample:(.items[0]//null)|{id,secretType,validity,state,locationPath}}' 2>/dev/null || true
ALERT_ID=$(echo "$LIST" | jq -r '.items[0].id // empty')

echo "-- Summary"
curl -sS "${BASE}/api/v1/ci/secret-scanning/alerts/summary" "${HDR[@]}" \
  | jq '{total,open,byState,byValidity,cue}' 2>/dev/null || true

if [[ -n "$ALERT_ID" ]]; then
  echo "-- Link findings (SECRETS / path / type match)"
  curl -sS -X POST "${BASE}/api/v1/ci/secret-scanning/alerts/${ALERT_ID}/link-findings" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{"dryRun":false}' \
    | jq '{matched,findingIds,cue}' 2>/dev/null || true

  echo "-- Resolve (false_positive | wont_fix | revoked | used_in_tests)"
  curl -sS -X POST "${BASE}/api/v1/ci/secret-scanning/alerts/${ALERT_ID}/resolve" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"resolution":"revoked","resolvedComment":"Wave 69 demo"}' \
    | jq '{id,state,resolution,cue}' 2>/dev/null || true

  echo "-- Reopen"
  curl -sS -X POST "${BASE}/api/v1/ci/secret-scanning/alerts/${ALERT_ID}/reopen" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '{id,state,cue}' 2>/dev/null || true
fi

echo "OK — Wave 69 Secret Scanning alerts inbox (not full GHAS / push protection SaaS)"
echo "    Completes GHAS trilogy with Dependabot (63) + Code Scanning (65)"
