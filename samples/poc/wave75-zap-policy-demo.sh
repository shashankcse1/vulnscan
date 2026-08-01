#!/usr/bin/env bash
# Wave 75 — OWASP ZAP policy / scan context registry lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 75 ZAP policy registry → ${BASE} =="

echo "-- Catalog (bundled baseline-quick / baseline-ajax / ci-strict / …)"
curl -sS "${BASE}/api/v1/policies/zap-policies" "${HDR[@]}" \
  | jq '{count,bundled:(.bundled//[])|map(.name),cue}' 2>/dev/null || true

echo "-- Create custom policy"
RS=$(curl -sS -X POST "${BASE}/api/v1/policies/zap-policies" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"lab-ajax-ci","description":"Wave 75 demo","scanMode":"BASELINE","ajaxSpider":true,"alertThreshold":"LOW","maxDurationMin":8,"failOnWarn":true}')
echo "$RS" | jq '{id,name,scanMode,ajaxSpider,alertThreshold}' 2>/dev/null || true
RS_ID=$(echo "$RS" | jq -r '.id // empty')

echo "-- Validate + resolve"
curl -sS -X POST "${BASE}/api/v1/policies/zap-policies/validate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"scanMode":"BASELINE","alertThreshold":"MEDIUM","maxDurationMin":5}' \
  | jq '{valid,zapArgs,cue}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/policies/zap-policies/resolve" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"scanMode":"BASELINE","alertThreshold":"HIGH","ajaxSpider":true}' \
  | jq '{source,ajaxSpider,zapArgs,cue}' 2>/dev/null || true

APP_ID="${APP_ID:-}"
if [[ -z "$APP_ID" ]]; then
  echo "-- Create demo application"
  APP=$(curl -sS -X POST "${BASE}/api/v1/applications" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"name":"wave75-demo-app","owners":"appsec"}')
  APP_ID=$(echo "$APP" | jq -r '.id // empty')
  echo "$APP" | jq '{id,name}' 2>/dev/null || true
fi

if [[ -n "$APP_ID" && -n "$RS_ID" ]]; then
  echo "-- Bind policy to application ${APP_ID}"
  curl -sS -X PUT "${BASE}/api/v1/applications/${APP_ID}/zap-policies" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"policyIds\":[\"${RS_ID}\"],\"mode\":\"REPLACE\"}" \
    | jq '{count,resolved:(.resolved|{source,scanMode,alertThreshold,zapArgs}),cue}' 2>/dev/null || true

  echo "-- Preview resolve"
  curl -sS -X POST "${BASE}/api/v1/applications/${APP_ID}/zap-policies/preview" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '{source,scanMode,ajaxSpider,alertThreshold,zapArgs}' 2>/dev/null || true
fi

echo "OK — Wave 75 OWASP ZAP policy registry (not ZAP Hub / Automation Framework SaaS)"
echo "    WEB_APP scans honor options.zapMode / alertThreshold / applicationId → zap-baseline args"
