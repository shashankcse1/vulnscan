#!/usr/bin/env bash
# Wave 77 — FOSSA-class license dependency / attribution graph lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 77 license attribution graph → ${BASE} =="

echo "-- Seed lab graph (demo-app → lodash/MIT → left-pad/GPL + mongo/SSPL)"
curl -sS -X POST "${BASE}/api/v1/licenses/graph/seed" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '{seeded,nodeCount,edgeCount,cue}' 2>/dev/null || true

echo "-- Graph overview"
curl -sS "${BASE}/api/v1/licenses/graph?limit=50" "${HDR[@]}" \
  | jq '{nodeCount,edgeCount,packages,licenses,dependsOn,attributedTo,cue}' 2>/dev/null || true

echo "-- Query GPL subgraph"
curl -sS "${BASE}/api/v1/licenses/graph/query?license=GPL-3.0&depth=2" "${HDR[@]}" \
  | jq '{seedCount,nodeCount,edgeCount,nodes:(.nodes//[])|map({type,name,complianceStatus})}' 2>/dev/null || true

echo "-- Attribution notice roll-up"
curl -sS "${BASE}/api/v1/licenses/attribution?limit=50" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({package,licenseId,complianceStatus}),cue}' 2>/dev/null || true

echo "-- Attribution CSV (head)"
curl -sS "${BASE}/api/v1/licenses/graph/export?format=csv&limit=20" "${HDR[@]}" | head -n 8 || true

echo "-- Rebuild from SBOMs + LICENSE findings"
curl -sS -X POST "${BASE}/api/v1/licenses/graph/rebuild" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '{sbomsParsed,packagesIndexed,dependsOnEdges,attributionEdges,nodeCount,cue}' 2>/dev/null || true

echo "OK — Wave 77 FOSSA-class license attribution graph lite (not Mend/FOSSA SaaS)"
