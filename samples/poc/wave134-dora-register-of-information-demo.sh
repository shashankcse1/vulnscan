#!/usr/bin/env bash
# Wave 134 — DORA Register of Information (RoI) lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 134 DORA RoI → ${BASE} =="

echo "-- Sync ICT third-party register (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/dora/roi/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue:(.doraRoi//.|{mode,upserted,cue})}' 2>/dev/null \
  | jq 'if .doraRoi then .doraRoi else . end' 2>/dev/null || true

echo "-- RoI entries"
curl -sS "${BASE}/api/v1/compliance/dora/roi?q=aws" "${HDR[@]}" \
  | jq '(.doraRoi//.)|{count,items:(.items//[])|map({remoteId,providerName,functionType,exitPlanPresent,riskRating})}' 2>/dev/null || true

ENTRY_ID=$(curl -sS "${BASE}/api/v1/compliance/dora/roi?limit=1" "${HDR[@]}" \
  | jq -r '(.doraRoi.items//.items)[0].id // empty' 2>/dev/null || true)

if [[ -n "${ENTRY_ID:-}" ]]; then
  echo "-- Bind + evaluate + generate register pack"
  curl -sS -X POST "${BASE}/api/v1/compliance/dora/roi/${ENTRY_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '(.doraRoi//.)|{providerName,applicationId,bound,cue}' 2>/dev/null || true
  curl -sS -X POST "${BASE}/api/v1/compliance/dora/roi/evaluate" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{}' \
    | jq '(.doraRoi//.)|{evaluated,flagged,gapCount,cue}' 2>/dev/null || true
  curl -sS -X POST "${BASE}/api/v1/compliance/dora/packs/generate" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"dryRun":false}' \
    | jq '(.doraRoi//.)|{generated,entryCount,cue}' 2>/dev/null || true
fi

PACK_ID=$(curl -sS "${BASE}/api/v1/compliance/dora/packs?limit=1" "${HDR[@]}" \
  | jq -r '(.doraRoi.items//.items)[0].id // empty' 2>/dev/null || true)

if [[ -n "${PACK_ID:-}" ]]; then
  echo "-- Export register pack"
  curl -sS "${BASE}/api/v1/compliance/dora/packs/${PACK_ID}/export" "${HDR[@]}" \
    | jq '(.doraRoi//.)|{status,entryCount,export:(.export//{}|{format,rowCount,columns})}' 2>/dev/null || true
fi

echo "-- Readiness + summary"
curl -sS "${BASE}/api/v1/compliance/dora/readiness" "${HDR[@]}" \
  | jq '(.doraRoi//.)|{scorePercent,entriesTotal,entriesClean,gapCount,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/dora/roi/summary" "${HDR[@]}" \
  | jq '(.doraRoi//.)|{entries,byFunctionType,byRiskRating,exitPlanGaps,cue}' 2>/dev/null || true

echo "OK — Wave 134 DORA RoI lite (not ESMA/ECB supervisory filing SaaS / full GRC / complete DORA RTS spreadsheet)"
echo "UI: Settings → Sync DORA RoI / DORA readiness pack"
