#!/usr/bin/env bash
# Wave 85 — Harbor tag retention + immutable tags (control plane; not blob daemon)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 85 Harbor retention / immutable tags → ${BASE} =="

PROJ=$(curl -sS "${BASE}/api/v1/registries/projects" "${HDR[@]}" \
  | jq -r '.[0].id // .items[0].id // empty' 2>/dev/null || true)
if [[ -z "${PROJ:-}" ]]; then
  echo "-- Create demo registry project"
  PROJ=$(curl -sS -X POST "${BASE}/api/v1/registries/projects" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"name":"wave85-demo","registryHost":"registry.example","projectPath":"lib/app","tags":"latest,v1"}' \
    | jq -r '.id // empty')
fi

if [[ -z "${PROJ:-}" ]]; then
  echo "No registry project available — create one in UI/API first"
  exit 1
fi

echo "-- Upsert retention policy (keepLastN=2, keepDays=30)"
curl -sS -X PUT "${BASE}/api/v1/registries/projects/${PROJ}/retention-policy" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"keep-recent","keepLastN":2,"keepDays":30,"tagPattern":".*","alwaysKeepLatest":true}' \
  | jq '{name,keepLastN,keepDays,alwaysKeepLatest,cue}' 2>/dev/null || true

echo "-- Add immutable tag pattern for releases"
curl -sS -X POST "${BASE}/api/v1/registries/projects/${PROJ}/immutable-tags" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"tagPattern":"release-.*","reason":"production releases"}' \
  | jq '{tagPattern,imagesMarked,cue}' 2>/dev/null || true

echo "-- Evaluate immutable overwrite"
curl -sS -X POST "${BASE}/api/v1/registries/projects/${PROJ}/immutable-tags/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"tag":"release-1.0.0"}' \
  | jq '{tag,immutable,overwriteAllowed,cue}' 2>/dev/null || true

echo "-- Retention preview"
curl -sS -X POST "${BASE}/api/v1/registries/projects/${PROJ}/retention-policy/preview" "${HDR[@]}" \
  | jq '{wouldDelete,protected,imagesConsidered,cue}' 2>/dev/null || true

echo "-- Retention execute (dry-run)"
curl -sS -X POST "${BASE}/api/v1/registries/projects/${PROJ}/retention-policy/execute" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true}' \
  | jq '{dryRun,wouldDelete,protected,runId,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/registries/retention/summary" "${HDR[@]}" \
  | jq '{projects,policies,policiesEnabled,immutableRules,immutableImages,cue}' 2>/dev/null || true

echo "OK — Wave 85 Harbor retention/immutable lite (catalog only; not blob daemon)"
