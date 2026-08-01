#!/usr/bin/env bash
# Wave 68 — Sonar quality profiles lite (per-language rule activation)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 68 Sonar quality profiles → ${BASE} =="

echo "-- Catalog (Sonar Way lite per language)"
curl -sS "${BASE}/api/v1/policies/quality-profiles" "${HDR[@]}" \
  | jq '{count,bundled:(.bundled//[])|map({name,language}),cue}' 2>/dev/null || true

SRC_ID=$(curl -sS "${BASE}/api/v1/policies/quality-profiles?language=java" "${HDR[@]}" \
  | jq -r '.profiles[0].id // empty')

if [[ -z "$SRC_ID" ]]; then
  echo "No java profile seeded"; exit 1
fi

echo "-- Copy Sonar Way lite → editable lab profile"
COPY=$(curl -sS -X POST "${BASE}/api/v1/policies/quality-profiles/copy" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"sourceId\":\"${SRC_ID}\",\"name\":\"Lab Java Profile\"}")
echo "$COPY" | jq '{id,name,language,activationCount,activeCount}' 2>/dev/null || true
PID=$(echo "$COPY" | jq -r '.id // empty')

echo "-- Deactivate / activate with severity override"
curl -sS -X POST "${BASE}/api/v1/policies/quality-profiles/${PID}/deactivate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"ruleKey":"builtin:hardcoded-password"}' \
  | jq '{ruleKey,active}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/policies/quality-profiles/${PID}/activate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"ruleKey":"builtin:hardcoded-password","severity":"CRITICAL"}' \
  | jq '{ruleKey,active,severity}' 2>/dev/null || true

echo "-- Validate + resolve"
curl -sS -X POST "${BASE}/api/v1/policies/quality-profiles/validate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"language":"java","ruleKeys":["builtin:sql-injection-sink","sast.sql-injection"]}' \
  | jq '{valid,issues,cue}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/policies/quality-profiles/resolve" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"profileId\":\"${PID}\"}" \
  | jq '{filtering,source,activeRules,severityOverrides}' 2>/dev/null || true

APP_ID="${APP_ID:-}"
if [[ -z "$APP_ID" ]]; then
  APP=$(curl -sS -X POST "${BASE}/api/v1/applications" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"name":"wave68-demo-app","owners":"appsec"}')
  APP_ID=$(echo "$APP" | jq -r '.id // empty')
fi

if [[ -n "$APP_ID" && -n "$PID" ]]; then
  echo "-- Bind to application ${APP_ID}"
  curl -sS -X PUT "${BASE}/api/v1/applications/${APP_ID}/quality-profiles" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"profileIds\":[\"${PID}\"],\"mode\":\"REPLACE\"}" \
    | jq '{count,resolved:(.resolved|{filtering,source,activeRules:(.activeRules//[])[0:5]})}' 2>/dev/null || true
fi

echo "OK — Wave 68 Sonar quality profiles lite (not SonarQube Quality Profile / rule DB sync)"
echo "    CODE scans: options.qualityProfileId / applicationId → BuiltinSastEngine filter"
