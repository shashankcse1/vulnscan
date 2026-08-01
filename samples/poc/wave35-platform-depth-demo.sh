#!/usr/bin/env bash
# Wave 35 — platform depth: ingress mTLS status, Neo4j, Harbor product, polyglot IAST
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

echo "== Wave 35 platform depth → ${BASE} =="

echo "-- mTLS status"
curl -sS "${BASE}/api/v1/admin/mtls" "${HDR[@]}" \
  | jq '{required,allowedDnCount,requestVerified,cue}' 2>/dev/null || true

echo "-- Neo4j status (SQL graph remains default unless VULNSCAN_NEO4J_ENABLED=true)"
curl -sS "${BASE}/api/v1/inventory/graph/neo4j/status" "${HDR[@]}" \
  | jq '{enabled,uri,nodeCount,edgeCount,cue}' 2>/dev/null || true

echo "-- Harbor product"
PROJ=$(curl -sS -X POST "${BASE}/api/v1/registries/projects" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"wave35-harbor","registryHost":"docker.io","projectPath":"library/alpine","tags":"latest"}')
echo "$PROJ" | jq '{id,name,cue}' 2>/dev/null || echo "$PROJ"
PID=$(echo "$PROJ" | jq -r '.id // empty')
if [[ -n "$PID" ]]; then
  curl -sS -X POST "${BASE}/api/v1/registries/projects/${PID}/robots" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"name":"ci-robot","scopes":"pull"}' \
    | jq '{id,name,tokenPrefix,token:(.token|tostring[0:16]+"…"),cue}' 2>/dev/null || true
  POL=$(curl -sS -X POST "${BASE}/api/v1/registries/projects/${PID}/replication" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"name":"to-mirror","destRegistry":"mirror.example.com","destProject":"backup"}')
  POL_ID=$(echo "$POL" | jq -r '.id // empty')
  [[ -n "$POL_ID" ]] && curl -sS -X POST "${BASE}/api/v1/registries/replication/${POL_ID}/run" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '{runId,status,imageCount,cue}' 2>/dev/null || true
  curl -sS -X POST "${BASE}/api/v1/registries/projects/${PID}/gc" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{"dryRun":true}' \
    | jq '{status,dryRun,candidateTags,cue}' 2>/dev/null || true
fi
curl -sS "${BASE}/api/v1/registries/product" "${HDR[@]}" | jq . 2>/dev/null || true

echo "-- Polyglot IAST ingest (Node sample + agent registry)"
curl -sS -X POST "${BASE}/api/v1/iast/events" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "$(jq -c '.events' "${ROOT}/samples/iast/events-node.json")" \
  | jq . 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/iast/events" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "$(jq -c '.events' "${ROOT}/samples/iast/events-python.json")" \
  | jq . 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/iast/events" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "$(jq -c '.events' "${ROOT}/samples/iast/events-dotnet.json")" \
  | jq . 2>/dev/null || true
curl -sS "${BASE}/api/v1/iast/agents/summary" "${HDR[@]}" | jq . 2>/dev/null || true

echo "Agents: agents/node · agents/python · agents/dotnet · vulnscan-iast-agent (Java)"
echo "Ingress: deploy/k8s/ingress-mtls.yaml · env VULNSCAN_MTLS_REQUIRED"
echo "Neo4j: VULNSCAN_NEO4J_ENABLED / VULNSCAN_NEO4J_URI (docker compose --profile graph)"
echo "UI: Registries → Harbor button · GET /admin/mtls"
echo "OK — Wave 35 platform depth pack"
