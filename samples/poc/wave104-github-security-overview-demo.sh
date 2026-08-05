#!/usr/bin/env bash
# Wave 104 — GitHub Security Overview / GHAS trilogy dashboard rollups lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 104 GitHub Security Overview → ${BASE} =="

echo "-- Seed GHAS trilogy inboxes (63/65/69)"
curl -sS -X POST "${BASE}/api/v1/remediation/security-alerts/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"ownerRepo":"acme/demo","limit":3}' \
  | jq '{upserted,mode}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/ci/code-scanning/alerts/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"ownerRepo":"acme/demo","limit":3}' \
  | jq '{upserted,mode}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/ci/secret-scanning/alerts/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"ownerRepo":"acme/demo","limit":3}' \
  | jq '{upserted,mode}' 2>/dev/null || true

echo "-- Sync Security Overview rollups"
curl -sS -X POST "${BASE}/api/v1/ci/github/security-overview/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,reposSeen,snapshots,cue}' 2>/dev/null || true

echo "-- Repos"
curl -sS "${BASE}/api/v1/ci/github/security-overview/repos?q=acme" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({ownerRepo,dependabotOpen,codeScanningOpen,secretScanningOpen,openTotal})}' 2>/dev/null || true

REPO_ID=$(curl -sS "${BASE}/api/v1/ci/github/security-overview/repos?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${REPO_ID:-}" ]]; then
  echo "-- Bind first repo"
  curl -sS -X POST "${BASE}/api/v1/ci/github/security-overview/repos/${REPO_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{ownerRepo,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Rollups by alertType + severity"
curl -sS "${BASE}/api/v1/ci/github/security-overview/rollups?dimension=alertType" "${HDR[@]}" \
  | jq '{dimension,total,items:(.items//[])[0:5]}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/ci/github/security-overview/rollups?dimension=severity" "${HDR[@]}" \
  | jq '{dimension,total,items:(.items//[])[0:5]}' 2>/dev/null || true

echo "-- Summary + CSV export"
curl -sS "${BASE}/api/v1/ci/github/security-overview/summary" "${HDR[@]}" \
  | jq '{repos,bound,dependabotOpen,codeScanningOpen,secretScanningOpen,openTotal,critical,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/ci/github/security-overview/export?format=csv&limit=10" "${HDR[@]}" \
  | jq '{format,count,csv:(.csv//""|split("\n")|.[0:4])}' 2>/dev/null || true

echo "OK — Wave 104 GitHub Security Overview lite (not full GHAS SaaS)"
echo "UI: Settings → GitHub Security Overview"
