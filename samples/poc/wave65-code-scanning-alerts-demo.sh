#!/usr/bin/env bash
# Wave 65 — GitHub Code Scanning alerts inbox (GHAS lite)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

OWNER_REPO="${OWNER_REPO:-acme/demo}"

echo "== Wave 65 Code Scanning alerts inbox → ${BASE} =="

echo "-- Sync (forceSeed lab; use GITHUB_TOKEN for live code-scanning/alerts API)"
SYNC=$(curl -sS -X POST "${BASE}/api/v1/ci/code-scanning/alerts/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"dryRun\":false,\"forceSeed\":true,\"ownerRepo\":\"${OWNER_REPO}\",\"limit\":6}")
echo "$SYNC" | jq '{mode,checked,upserted,cue}' 2>/dev/null || true

echo "-- Inbox list (OPEN)"
LIST=$(curl -sS "${BASE}/api/v1/ci/code-scanning/alerts?state=OPEN&limit=10" "${HDR[@]}")
echo "$LIST" | jq '{count,total,bySeverity,sample:(.items[0]//null)|{id,ruleId,toolName,severity,state}}' 2>/dev/null || true
ALERT_ID=$(echo "$LIST" | jq -r '.items[0].id // empty')

echo "-- Summary"
curl -sS "${BASE}/api/v1/ci/code-scanning/alerts/summary" "${HDR[@]}" \
  | jq '{total,open,byState,cue}' 2>/dev/null || true

if [[ -n "$ALERT_ID" ]]; then
  echo "-- Link findings (rule/path match)"
  curl -sS -X POST "${BASE}/api/v1/ci/code-scanning/alerts/${ALERT_ID}/link-findings" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{"dryRun":false}' \
    | jq '{matched,findingIds,cue}' 2>/dev/null || true

  echo "-- Dismiss (reasons: false positive | won't fix | used in tests)"
  curl -sS -X POST "${BASE}/api/v1/ci/code-scanning/alerts/${ALERT_ID}/dismiss" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"dismissedReason":"won'\''t fix","dismissedComment":"Wave 65 demo"}' \
    | jq '{id,state,dismissedReason,cue}' 2>/dev/null || true

  echo "-- Reopen"
  curl -sS -X POST "${BASE}/api/v1/ci/code-scanning/alerts/${ALERT_ID}/reopen" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '{id,state,cue}' 2>/dev/null || true
fi

echo "OK — Wave 65 Code Scanning alerts inbox (not full GHAS SaaS)"
