#!/usr/bin/env bash
# Wave 74 — Sonar Issues inbox lite (bugs / vulns / code smells)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi
PROJECT_KEY="${PROJECT_KEY:-acme/demo}"

echo "== Wave 74 Sonar Issues → ${BASE} =="

echo "-- Sync (forceSeed; or live SONAR_TOKEN + SONAR_URL)"
SYNC=$(curl -sS -X POST "${BASE}/api/v1/ci/sonar-issues/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"dryRun\":false,\"forceSeed\":true,\"projectKey\":\"${PROJECT_KEY}\",\"limit\":6}")
echo "$SYNC" | jq '{mode,upserted,projectKey,cue}' 2>/dev/null || true

echo "-- Inbox OPEN"
LIST=$(curl -sS "${BASE}/api/v1/ci/sonar-issues?status=OPEN&limit=10" "${HDR[@]}")
echo "$LIST" | jq '{count,byType,items:(.items//[])[:3]|map({id,ruleKey,issueType,severity})}' 2>/dev/null || true
IID=$(echo "$LIST" | jq -r '.items[0].id // empty')

if [[ -n "$IID" ]]; then
  echo "-- Confirm ${IID}"
  curl -sS -X POST "${BASE}/api/v1/ci/sonar-issues/${IID}/confirm" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '{id,status,cue}' 2>/dev/null || true

  echo "-- Resolve FALSE_POSITIVE"
  curl -sS -X POST "${BASE}/api/v1/ci/sonar-issues/${IID}/resolve" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"resolution":"FALSE_POSITIVE","comment":"Wave 74 demo"}' \
    | jq '{id,status,resolution,cue}' 2>/dev/null || true

  echo "-- Reopen"
  curl -sS -X POST "${BASE}/api/v1/ci/sonar-issues/${IID}/reopen" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '{id,status,cue}' 2>/dev/null || true

  echo "-- Link findings"
  curl -sS -X POST "${BASE}/api/v1/ci/sonar-issues/${IID}/link-findings" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{"dryRun":false}' \
    | jq '{matchedCount,findingIds,cue}' 2>/dev/null || true
fi

echo "-- Summary"
curl -sS "${BASE}/api/v1/ci/sonar-issues/summary" "${HDR[@]}" \
  | jq '{total,open,resolved,byType,bySeverity,cue}' 2>/dev/null || true

echo "OK — Wave 74 Sonar Issues inbox (not SonarQube Issues SaaS)"
