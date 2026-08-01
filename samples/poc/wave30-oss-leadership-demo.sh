#!/usr/bin/env bash
# Wave 30 — OSS leadership: API tokens, DT portfolio, DD engagements
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 30 OSS leadership → ${BASE} =="

echo "-- Create API token (shown once)"
TOK_JSON=$(curl -sS -X POST "${BASE}/api/v1/api-tokens" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"wave30-demo","role":"ANALYST"}')
echo "$TOK_JSON" | jq '{id,name,prefix,role,cue}' 2>/dev/null || echo "$TOK_JSON"
DEMO_TOKEN=$(echo "$TOK_JSON" | jq -r '.token // empty' 2>/dev/null || true)
TOK_HDR=("${HDR[@]}")
if [[ -n "${DEMO_TOKEN}" && "${DEMO_TOKEN}" != "null" ]]; then
  TOK_HDR=(-H "X-API-Key: ${DEMO_TOKEN}")
fi

echo "-- Create application (product)"
APP_JSON=$(curl -sS -X POST "${BASE}/api/v1/applications" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"wave30-payments","owners":"appsec","criticality":1,"tags":"prod,demo","repositoryIds":[]}')
APP_ID=$(echo "$APP_JSON" | jq -r '.id // empty' 2>/dev/null || true)
echo "$APP_JSON" | jq '{id,name,criticality,tags}' 2>/dev/null || echo "$APP_JSON"

echo "-- Portfolio summary"
curl -sS "${BASE}/api/v1/portfolio" "${TOK_HDR[@]}" | jq '{projectCount,sbomCount,openFindings,cue}' 2>/dev/null || true

if [[ -n "${APP_ID}" ]]; then
  echo "-- Engagement (DefectDojo Product→Engagement)"
  curl -sS -X POST "${BASE}/api/v1/engagements" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"title\":\"Wave30 engagement\",\"applicationId\":\"${APP_ID}\"}" \
    | jq '{id,title,applicationId,findingCount,cue}' 2>/dev/null || true
fi

echo "-- Component inventory"
curl -sS "${BASE}/api/v1/portfolio/components?limit=20" "${TOK_HDR[@]}" \
  | jq '{count,cue}' 2>/dev/null || true

echo "UI: /portfolio · Settings → API tokens"
echo "OK — Wave 30 OSS leadership pack"
