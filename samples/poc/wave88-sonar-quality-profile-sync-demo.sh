#!/usr/bin/env bash
# Wave 88 — Sonar Quality Profile / rule DB catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 88 Sonar QP sync → ${BASE} =="

echo "-- Sync QP catalog (forceSeed lab / live SONAR_TOKEN+SONAR_URL when set)"
curl -sS -X POST "${BASE}/api/v1/integrations/sonar/quality-profiles/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false,"syncActivations":true}' \
  | jq '{mode,upserted,checked,cue}' 2>/dev/null || true

echo "-- List / filter by language"
curl -sS "${BASE}/api/v1/integrations/sonar/quality-profiles?language=java&limit=10" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,language,ruleCount,pulled,bound})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/sonar/quality-profiles/summary" "${HDR[@]}" \
  | jq '{profiles,bound,pulled,ruleActivations,seedSource,liveSource,cue}' 2>/dev/null || true

FIRST=$(curl -sS "${BASE}/api/v1/integrations/sonar/quality-profiles?language=java&limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty')
if [[ -n "$FIRST" ]]; then
  echo "-- Sync activations for first java profile"
  curl -sS -X POST "${BASE}/api/v1/integrations/sonar/quality-profiles/${FIRST}/activations/sync" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"forceSeed":true,"dryRun":false}' \
    | jq '{mode,ruleCount,cue}' 2>/dev/null || true

  echo "-- Bind first profile → local application"
  curl -sS -X POST "${BASE}/api/v1/integrations/sonar/quality-profiles/${FIRST}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Pull-mapped (upsert local quality profiles + optional app bind)"
curl -sS -X POST "${BASE}/api/v1/integrations/sonar/quality-profiles/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":5,"bindApps":true}' \
  | jq '{pulled,bound,considered,items:(.items//[])|map({name,language,localProfileId,error}),cue}' 2>/dev/null || true

echo "OK — Wave 88 Sonar QP / rule DB sync lite (not full SonarQube Quality Profile SaaS)"
