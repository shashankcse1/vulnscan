#!/usr/bin/env bash
# Wave 55 — DT analysis depth: summary, CVE/component, metrics, trend, portfolio evaluate
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 55 DT analysis depth → ${BASE} =="

echo "-- Analysis summary"
curl -sS "${BASE}/api/v1/portfolio/analysis/summary" "${HDR[@]}" \
  | jq '{projectCount,affectedProjects,openFindings,uniqueCves,kev,epssHigh,staleSbomProjects,topCves:(.topCves[0:3]),cue}' 2>/dev/null || true

APP_ID="${APP_ID:-}"
if [[ -z "${APP_ID}" ]]; then
  APP_ID=$(curl -sS "${BASE}/api/v1/portfolio" "${HDR[@]}" \
    | jq -r '.projects[0].id // empty' 2>/dev/null || true)
fi

CVE=$(curl -sS "${BASE}/api/v1/portfolio/analysis/summary" "${HDR[@]}" \
  | jq -r '.topCves[0].cveId // empty' 2>/dev/null || true)
if [[ -n "${CVE}" ]]; then
  echo "-- CVE impact ${CVE}"
  curl -sS "${BASE}/api/v1/portfolio/cves/${CVE}" "${HDR[@]}" \
    | jq '{cveId,worstSeverity,kev,maxEpss,projectCount,components,cue}' 2>/dev/null || true
fi

echo "-- Component vulns (left-pad)"
curl -sS "${BASE}/api/v1/portfolio/analysis/component-vulns?component=left-pad&limit=10" "${HDR[@]}" \
  | jq '{component,count,uniqueCves,affectedProjects,cue}' 2>/dev/null || true

if [[ -n "${APP_ID}" && "${APP_ID}" != "null" ]]; then
  echo "-- App components ${APP_ID}"
  curl -sS "${BASE}/api/v1/portfolio/${APP_ID}/components?limit=10" "${HDR[@]}" \
    | jq '{name,count,top:(.components[0:3]|map({componentKey,openVulns,cveCount})),cue}' 2>/dev/null || true

  echo "-- Metrics"
  curl -sS "${BASE}/api/v1/portfolio/${APP_ID}/vulnerabilities/metrics" "${HDR[@]}" \
    | jq '{name,openFindings,uniqueCves,kev,epssHigh,bySeverity,cue}' 2>/dev/null || true

  echo "-- Snapshot + trend"
  curl -sS -X POST "${BASE}/api/v1/portfolio/${APP_ID}/vulnerabilities/snapshot" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '{openFindings,critical,high,snapshotCount,cue}' 2>/dev/null || true
  curl -sS "${BASE}/api/v1/portfolio/${APP_ID}/vulnerabilities/trend?days=14" "${HDR[@]}" \
    | jq '{days,points:(.points|length),snapshots:(.snapshots|length),cue}' 2>/dev/null || true

  echo "-- Evaluate portfolio (single app)"
  curl -sS -X POST "${BASE}/api/v1/analysis/policy/evaluate/portfolio" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"applicationId\":\"${APP_ID}\"}" \
    | jq '{passed,passedCount,failedCount,projects:[.projects[]?|{name,passed,violations}],cue}' 2>/dev/null || true
else
  echo "No portfolio project — set APP_ID=… or create an application"
fi

echo "-- Evaluate full portfolio"
curl -sS -X POST "${BASE}/api/v1/analysis/policy/evaluate/portfolio" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '{passed,projectCount,passedCount,failedCount,cue}' 2>/dev/null || true

echo "OK — Wave 55 DT analysis depth (not full Dependency-Track SaaS)"
