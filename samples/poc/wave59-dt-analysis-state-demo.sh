#!/usr/bin/env bash
# Wave 59 — DT vulnerability analysis state + OpenVEX bridge
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

APP_ID="${APP_ID:-}"
CVE_ID="${CVE_ID:-CVE-2024-9001}"
COMPONENT="${COMPONENT:-left-pad}"
VERSION="${VERSION:-1.0.0}"

echo "== Wave 59 DT analysis state → ${BASE} =="

if [[ -z "$APP_ID" ]]; then
  APP_ID=$(curl -sS "${BASE}/api/v1/applications" "${HDR[@]}" \
    | jq -r '.[0].id // empty' 2>/dev/null || true)
fi
if [[ -z "$APP_ID" ]]; then
  echo "Need APP_ID (or at least one application on ${BASE})"
  exit 1
fi

echo "-- Upsert NOT_AFFECTED analysis (app=${APP_ID} ${COMPONENT}@${VERSION} ${CVE_ID})"
STATE=$(curl -sS -X PUT "${BASE}/api/v1/portfolio/analysis/states" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "$(jq -n \
    --arg app "$APP_ID" \
    --arg c "$COMPONENT" \
    --arg v "$VERSION" \
    --arg cve "$CVE_ID" \
    '{applicationId:$app,component:$c,version:$v,cveId:$cve,state:"NOT_AFFECTED",response:"WILL_NOT_FIX",justification:"code_not_reachable",details:"Wave 59 demo — not reachable"}')")
echo "$STATE" | jq '{id,state,component,version,cveId,bridgeReady,cue}' 2>/dev/null || true
AID=$(echo "$STATE" | jq -r '.id // empty')

echo "-- List / rollup / enriched summary"
curl -sS "${BASE}/api/v1/portfolio/analysis/states?applicationId=${APP_ID}&limit=20" "${HDR[@]}" \
  | jq '{count:(.states|length),rollup:(.rollup|{total,analyzedCount,bridgeReady}),cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/portfolio/analysis/states/rollup" "${HDR[@]}" \
  | jq '{total,analyzedCount,byAnalysisState,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/portfolio/analysis/summary" "${HDR[@]}" \
  | jq '{openFindings,analyzedCount,analysisBridgeReady,byAnalysisState,cue}' 2>/dev/null || true

if [[ -n "$AID" ]]; then
  echo "-- Apply VEX dry-run (id=${AID})"
  curl -sS -X POST "${BASE}/api/v1/portfolio/analysis/states/${AID}/apply-vex" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"dryRun":true,"createSuppression":true}' \
    | jq '{dryRun,state,planned,cue}' 2>/dev/null || true
fi

echo "-- OpenVEX export from analysis"
curl -sS "${BASE}/api/v1/vex?source=analysis" "${HDR[@]}" \
  | jq '{context:."@context",statements:(.statements|length),sample:(.statements[0]//null)}' 2>/dev/null || true

echo "OK — Wave 59 DT analysis state + VEX bridge (not full Dependency-Track SaaS)"
