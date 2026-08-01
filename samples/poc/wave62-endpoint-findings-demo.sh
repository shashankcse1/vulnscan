#!/usr/bin/env bash
# Wave 62 — DefectDojo Endpoint↔Finding binding + engagement findings report
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

ENG_ID="${ENG_ID:-}"
SCAN_ID="${SCAN_ID:-}"
APP_ID="${APP_ID:-}"

echo "== Wave 62 Endpoint↔Finding + findings report → ${BASE} =="

if [[ -z "$ENG_ID" ]]; then
  ENG_ID=$(curl -sS "${BASE}/api/v1/engagements" "${HDR[@]}" \
    | jq -r '.[0].id // empty' 2>/dev/null || true)
fi
if [[ -z "$SCAN_ID" ]]; then
  SCAN_ID=$(curl -sS "${BASE}/api/v1/scans" "${HDR[@]}" \
    | jq -r '[.[] | select(.status=="COMPLETED")][0].id // empty' 2>/dev/null || true)
fi
if [[ -z "$APP_ID" ]]; then
  APP_ID=$(curl -sS "${BASE}/api/v1/applications" "${HDR[@]}" \
    | jq -r '.[0].id // empty' 2>/dev/null || true)
fi

if [[ -z "$ENG_ID" && -n "$APP_ID" ]]; then
  ENG_ID=$(curl -sS -X POST "${BASE}/api/v1/engagements" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"title\":\"Wave62 demo\",\"applicationId\":\"${APP_ID}\"}" \
    | jq -r '.id // empty')
fi

if [[ -z "$ENG_ID" ]]; then
  echo "Need ENG_ID or APP_ID to create engagement"
  exit 1
fi

echo "-- Derive endpoints (+ bind by location) scan=${SCAN_ID:-none}"
DERIVE_BODY='{}'
if [[ -n "$SCAN_ID" ]]; then
  DERIVE_BODY=$(jq -n --arg s "$SCAN_ID" '{scanId:$s}')
fi
DERIVED=$(curl -sS -X POST "${BASE}/api/v1/engagements/${ENG_ID}/endpoints/derive" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d "$DERIVE_BODY")
echo "$DERIVED" | jq '{created,bound,endpoints:(.endpoints|length),cue}' 2>/dev/null || true
EP_ID=$(echo "$DERIVED" | jq -r '.endpoints[0].id // empty')

if [[ -n "$EP_ID" && -n "$SCAN_ID" ]]; then
  echo "-- Bind-from-scan dry-run on endpoint ${EP_ID}"
  curl -sS -X POST "${BASE}/api/v1/engagements/${ENG_ID}/endpoints/${EP_ID}/bind-from-scan" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"scanId\":\"${SCAN_ID}\",\"dryRun\":true}" \
    | jq '{matched,bound,dryRun,cue}' 2>/dev/null || true

  echo "-- List endpoint findings"
  curl -sS "${BASE}/api/v1/engagements/${ENG_ID}/endpoints/${EP_ID}/findings?limit=20" "${HDR[@]}" \
    | jq '{count,totalBound,endpoint,cue}' 2>/dev/null || true
fi

echo "-- Findings report (JSON)"
curl -sS "${BASE}/api/v1/engagements/${ENG_ID}/findings/report?format=json" "${HDR[@]}" \
  | jq '{count,testBindings,endpointBindings,bySeverity,cue}' 2>/dev/null || true

echo "-- Tree"
curl -sS "${BASE}/api/v1/engagements/${ENG_ID}/tree" "${HDR[@]}" \
  | jq '{title,endpoints:(.endpoints|length),endpointFindingBindings,testFindingBindings,cue}' 2>/dev/null || true

echo "OK — Wave 62 Endpoint↔Finding + report (not full DefectDojo SaaS)"
