#!/usr/bin/env bash
# Wave 98 — GitLab Security Dashboard rollups lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 98 GitLab Security Dashboard → ${BASE} =="

echo "-- Seed Wave 70 vulnerability inbox"
curl -sS -X POST "${BASE}/api/v1/ci/gitlab/vulnerability-findings/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"projectPath":"acme/demo","limit":4}' \
  | jq '{upserted,mode,cue}' 2>/dev/null || true

echo "-- Sync Security Dashboard rollups"
curl -sS -X POST "${BASE}/api/v1/ci/gitlab/security-dashboard/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false,"groupPath":"acme"}' \
  | jq '{mode,upserted,projectsSeen,snapshots,cue}' 2>/dev/null || true

echo "-- Projects"
curl -sS "${BASE}/api/v1/ci/gitlab/security-dashboard/projects?groupPath=acme" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({projectPath,openCount,criticalCount,highCount})}' 2>/dev/null || true

PROJ_ID=$(curl -sS "${BASE}/api/v1/ci/gitlab/security-dashboard/projects?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${PROJ_ID:-}" ]]; then
  echo "-- Bind first project (autoCreate app)"
  curl -sS -X POST "${BASE}/api/v1/ci/gitlab/security-dashboard/projects/${PROJ_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{projectPath,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Rollups by severity + reportType"
curl -sS "${BASE}/api/v1/ci/gitlab/security-dashboard/rollups?dimension=severity&groupPath=acme" "${HDR[@]}" \
  | jq '{dimension,total,items:(.items//[])[0:5]}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/ci/gitlab/security-dashboard/rollups?dimension=reportType&groupPath=acme" "${HDR[@]}" \
  | jq '{dimension,total,items:(.items//[])[0:5]}' 2>/dev/null || true

echo "-- Summary + CSV export"
curl -sS "${BASE}/api/v1/ci/gitlab/security-dashboard/summary" "${HDR[@]}" \
  | jq '{projects,bound,open,critical,high,bySeverity,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/ci/gitlab/security-dashboard/export?format=csv&limit=10" "${HDR[@]}" \
  | jq '{format,count,csv:(.csv//""|split("\n")|.[0:4])}' 2>/dev/null || true

echo "OK — Wave 98 GitLab Security Dashboard lite (not Ultimate Security Center / vuln-mgmt SaaS)"
echo "UI: Settings → GitLab Security Dashboard"
