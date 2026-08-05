#!/usr/bin/env bash
# Wave 102 — Sonar Hotspots + Issues Security Dashboard rollups lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 102 Sonar Security Dashboard → ${BASE} =="

echo "-- Seed Wave 72 hotspots + Wave 74 issues"
curl -sS -X POST "${BASE}/api/v1/ci/security-hotspots/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"projectKey":"acme/demo","limit":4}' \
  | jq '{upserted,mode,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/ci/sonar-issues/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"projectKey":"acme/demo","limit":4}' \
  | jq '{upserted,mode,cue}' 2>/dev/null || true

echo "-- Sync Security Dashboard rollups"
curl -sS -X POST "${BASE}/api/v1/ci/sonar/security-dashboard/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,projectsSeen,snapshots,cue}' 2>/dev/null || true

echo "-- Projects"
curl -sS "${BASE}/api/v1/ci/sonar/security-dashboard/projects?q=acme" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({projectKey,hotspotToReview,issueOpen,blockerCount})}' 2>/dev/null || true

PROJ_ID=$(curl -sS "${BASE}/api/v1/ci/sonar/security-dashboard/projects?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${PROJ_ID:-}" ]]; then
  echo "-- Bind first project (autoCreate app)"
  curl -sS -X POST "${BASE}/api/v1/ci/sonar/security-dashboard/projects/${PROJ_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{projectKey,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Rollups by severity + hotspot status"
curl -sS "${BASE}/api/v1/ci/sonar/security-dashboard/rollups?dimension=severity" "${HDR[@]}" \
  | jq '{dimension,total,items:(.items//[])[0:5]}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/ci/sonar/security-dashboard/rollups?dimension=status" "${HDR[@]}" \
  | jq '{dimension,total,items:(.items//[])[0:5]}' 2>/dev/null || true

echo "-- Summary + CSV export"
curl -sS "${BASE}/api/v1/ci/sonar/security-dashboard/summary" "${HDR[@]}" \
  | jq '{projects,bound,hotspotToReview,issueOpen,blocker,critical,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/ci/sonar/security-dashboard/export?format=csv&limit=10" "${HDR[@]}" \
  | jq '{format,count,csv:(.csv//""|split("\n")|.[0:4])}' 2>/dev/null || true

echo "OK — Wave 102 Sonar Security Dashboard lite (not SonarQube Hotspots/Issues SaaS)"
echo "UI: Settings → Sonar Security Dashboard"
