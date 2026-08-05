#!/usr/bin/env bash
# Wave 90 — OPA control-plane deepen lite (pack catalog / bind / decision log)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 90 OPA control-plane → ${BASE} =="

echo "-- Sync bundled OPA packs (release|strict|ci)"
SYNC=$(curl -sS -X POST "${BASE}/api/v1/policies/opa/packs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}')
echo "$SYNC" | jq '{mode,upserted,checked,cue}' 2>/dev/null || echo "$SYNC"

echo "-- Pack catalog"
curl -sS "${BASE}/api/v1/policies/opa/packs" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,source,bound,regoBytes})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/policies/opa/packs/summary" "${HDR[@]}" \
  | jq '{packs,bound,bundledSource,decisions,passed,failed,cue}' 2>/dev/null || true

RELEASE_ID=$(curl -sS "${BASE}/api/v1/policies/opa/packs" "${HDR[@]}" \
  | jq -r '.items[]|select(.name=="release")|.id' 2>/dev/null | head -1)

APP_ID=$(curl -sS -X POST "${BASE}/api/v1/applications" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"wave90-opa-demo"}' \
  | jq -r '.id // .applicationId // empty' 2>/dev/null || true)

if [[ -n "${RELEASE_ID:-}" && -n "${APP_ID:-}" ]]; then
  echo "-- Bind release pack → app ${APP_ID}"
  curl -sS -X POST "${BASE}/api/v1/policies/opa/packs/${RELEASE_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"applicationId\":\"${APP_ID}\"}" \
    | jq '{name,bound,applicationId,cue}' 2>/dev/null || true

  echo "-- Evaluate with CRITICAL finding (expect fail)"
  curl -sS -X POST "${BASE}/api/v1/policies/opa/packs/${RELEASE_ID}/evaluate" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"applicationId\":\"${APP_ID}\",\"findings\":[{\"title\":\"Lab CRITICAL\",\"severity\":\"CRITICAL\",\"category\":\"SAST\"}]}" \
    | jq '{passed,policy,engine,decisionId,violationCount:(.violations//[])|length,cue}' 2>/dev/null || true
elif [[ -n "${RELEASE_ID:-}" ]]; then
  echo "-- Evaluate without app bind (inline findings)"
  curl -sS -X POST "${BASE}/api/v1/policies/opa/packs/${RELEASE_ID}/evaluate" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"findings":[{"title":"Lab CRITICAL","severity":"CRITICAL","category":"SAST"}]}' \
    | jq '{passed,policy,engine,decisionId,cue}' 2>/dev/null || true
fi

echo "-- Decision log"
curl -sS "${BASE}/api/v1/policies/opa/decisions?limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({packName,passed,violationCount,engine})}' 2>/dev/null || true

echo "OK — Wave 90 OPA control-plane deepen lite (not Styra DAS / OPA Enterprise SaaS)"
echo "UI: Settings → Sync OPA packs / OPA decisions"
