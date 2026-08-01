#!/usr/bin/env bash
# Wave 72 — Sonar Security Hotspots inbox lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi
PROJECT_KEY="${PROJECT_KEY:-acme/demo}"

echo "== Wave 72 Security Hotspots → ${BASE} =="

echo "-- Sync (forceSeed; or live SONAR_TOKEN + SONAR_URL)"
SYNC=$(curl -sS -X POST "${BASE}/api/v1/ci/security-hotspots/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"dryRun\":false,\"forceSeed\":true,\"projectKey\":\"${PROJECT_KEY}\",\"limit\":6}")
echo "$SYNC" | jq '{mode,upserted,projectKey,cue}' 2>/dev/null || true

echo "-- Inbox TO_REVIEW"
LIST=$(curl -sS "${BASE}/api/v1/ci/security-hotspots?status=TO_REVIEW&limit=10" "${HDR[@]}")
echo "$LIST" | jq '{count,byCategory,items:(.items//[])[:3]|map({id,ruleKey,securityCategory,vulnerabilityProbability})}' 2>/dev/null || true
HID=$(echo "$LIST" | jq -r '.items[0].id // empty')

if [[ -n "$HID" ]]; then
  echo "-- Review SAFE ${HID}"
  curl -sS -X POST "${BASE}/api/v1/ci/security-hotspots/${HID}/review" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"resolution":"SAFE","comment":"Wave 72 demo"}' \
    | jq '{id,status,resolution,cue}' 2>/dev/null || true

  echo "-- Reopen"
  curl -sS -X POST "${BASE}/api/v1/ci/security-hotspots/${HID}/reopen" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '{id,status,cue}' 2>/dev/null || true

  echo "-- Link findings"
  curl -sS -X POST "${BASE}/api/v1/ci/security-hotspots/${HID}/link-findings" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{"dryRun":false}' \
    | jq '{matchedCount,findingIds,cue}' 2>/dev/null || true
fi

echo "-- Summary"
curl -sS "${BASE}/api/v1/ci/security-hotspots/summary" "${HDR[@]}" \
  | jq '{total,toReview,reviewed,byCategory,cue}' 2>/dev/null || true

echo "OK — Wave 72 Sonar Security Hotspots inbox (not SonarQube Hotspots SaaS)"
