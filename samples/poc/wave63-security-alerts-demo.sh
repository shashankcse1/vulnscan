#!/usr/bin/env bash
# Wave 63 — Dependabot security-alerts inbox (GitHub Dependabot Alerts API lite)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

OWNER_REPO="${OWNER_REPO:-acme/demo}"

echo "== Wave 63 security-alerts inbox → ${BASE} =="

echo "-- Sync (forceSeed lab; use GITHUB_TOKEN for live Dependabot Alerts API)"
SYNC=$(curl -sS -X POST "${BASE}/api/v1/remediation/security-alerts/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"dryRun\":false,\"forceSeed\":true,\"ownerRepo\":\"${OWNER_REPO}\",\"limit\":6}")
echo "$SYNC" | jq '{mode,checked,upserted,cue}' 2>/dev/null || true

echo "-- Inbox list (OPEN)"
LIST=$(curl -sS "${BASE}/api/v1/remediation/security-alerts?state=OPEN&limit=10" "${HDR[@]}")
echo "$LIST" | jq '{count,total,bySeverity,sample:(.items[0]//null)|{id,packageName,cveId,severity,state}}' 2>/dev/null || true
ALERT_ID=$(echo "$LIST" | jq -r '.items[0].id // empty')

echo "-- Summary"
curl -sS "${BASE}/api/v1/remediation/security-alerts/summary" "${HDR[@]}" \
  | jq '{total,open,byState,cue}' 2>/dev/null || true

if [[ -n "$ALERT_ID" ]]; then
  echo "-- Link findings (CVE/package match)"
  curl -sS -X POST "${BASE}/api/v1/remediation/security-alerts/${ALERT_ID}/link-findings" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"dryRun":false}' \
    | jq '{matched,findingIds,cue}' 2>/dev/null || true

  echo "-- Dismiss (GitHub reasons: fix_started|inaccurate|no_bandwidth|not_used|tolerable_risk)"
  curl -sS -X POST "${BASE}/api/v1/remediation/security-alerts/${ALERT_ID}/dismiss" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"dismissedReason":"tolerable_risk","dismissedComment":"Wave 63 demo"}' \
    | jq '{id,state,dismissedReason,cue}' 2>/dev/null || true

  echo "-- Reopen"
  curl -sS -X POST "${BASE}/api/v1/remediation/security-alerts/${ALERT_ID}/reopen" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '{id,state,cue}' 2>/dev/null || true
fi

echo "OK — Wave 63 Dependabot security-alerts inbox (not full Dependabot multi-org SaaS)"
