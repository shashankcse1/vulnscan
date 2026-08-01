#!/usr/bin/env bash
# Wave 49 — Registry vulnerability ops: overview, metrics, by-image, delta, CSV
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 49 registry vuln ops → ${BASE} =="

echo "-- Overview"
curl -sS "${BASE}/api/v1/registries/vulnerabilities/overview" "${HDR[@]}" \
  | jq '{projectCount,affectedProjects,open,kev,maxEpss,bySeverity,top:(.projects[0]//null)|{name,riskScore,open},cue}' 2>/dev/null || true

PID=$(curl -sS "${BASE}/api/v1/registries/projects" "${HDR[@]}" | jq -r '.[0].id // empty' 2>/dev/null || true)
if [[ -z "${PID}" ]]; then
  echo "Creating demo registry project…"
  PID=$(curl -sS -X POST "${BASE}/api/v1/registries/projects" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"name":"demo-reg","registryHost":"docker.io","projectPath":"library/alpine","tags":"latest"}' \
    | jq -r '.id')
fi
echo "projectId=$PID"

echo "-- Metrics"
curl -sS "${BASE}/api/v1/registries/projects/${PID}/vulnerabilities/metrics" "${HDR[@]}" \
  | jq '{name,open,kev,riskScore,exploitability,avgAgeDays,topCves:(.topCves|.[0:3]),cue}' 2>/dev/null || true

echo "-- By image"
curl -sS "${BASE}/api/v1/registries/projects/${PID}/vulnerabilities/by-image" "${HDR[@]}" \
  | jq '{imageCount,images:[.images[]?|{imageRef,tag,findingCount,kev}],cue}' 2>/dev/null || true

echo "-- Delta"
curl -sS "${BASE}/api/v1/registries/projects/${PID}/vulnerabilities/delta" "${HDR[@]}" \
  | jq '{newCount,fixedCount,persistingCount,regressedCount,cue}' 2>/dev/null || true

echo "-- CSV export (head)"
curl -sS "${BASE}/api/v1/registries/projects/${PID}/vulnerabilities/export?format=csv&limit=5" "${HDR[@]}" | head -n 6 || true

echo "OK — Wave 49 registry vulnerability ops"
