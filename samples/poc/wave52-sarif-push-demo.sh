#!/usr/bin/env bash
# Wave 52 — SARIF Code Scanning: status, preview, bundle, push dry-run
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 52 SARIF Code Scanning push → ${BASE} =="

echo "-- CI SARIF status"
curl -sS "${BASE}/api/v1/ci/sarif/status" "${HDR[@]}" \
  | jq '{githubTokenConfigured,ready,api,cue}' 2>/dev/null || true

SCAN_ID="${SCAN_ID:-}"
if [[ -z "${SCAN_ID}" ]]; then
  echo "-- Resolve latest completed scan"
  SCAN_ID=$(curl -sS "${BASE}/api/v1/scans?status=COMPLETED" "${HDR[@]}" \
    | jq -r '.items[0].id // .content[0].id // .[0].id // empty' 2>/dev/null || true)
fi
if [[ -z "${SCAN_ID}" || "${SCAN_ID}" == "null" ]]; then
  echo "No COMPLETED scan found — set SCAN_ID=… or run a scan first"
  exit 0
fi
echo "Using scan ${SCAN_ID}"

echo "-- Preview"
curl -sS "${BASE}/api/v1/scans/${SCAN_ID}/sarif/preview?policy=release" "${HDR[@]}" \
  | jq '{scanId,findingsResultCount,gateResultCount,gatePassed,ready,cue}' 2>/dev/null || true

echo "-- Bundle (keys only)"
curl -sS "${BASE}/api/v1/scans/${SCAN_ID}/sarif/bundle?policy=ci" "${HDR[@]}" \
  | jq '{scanId,policy,preferred,gatePassed,hasFindings:(.findingsSarif!=null),hasGate:(.gateSarif!=null),cue}' 2>/dev/null || true

echo "-- Push dry-run (gate SARIF)"
curl -sS -X POST "${BASE}/api/v1/scans/${SCAN_ID}/sarif/push" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"source":"gate","policy":"release","ownerRepo":"acme/app","commitSha":"deadbeef"}' \
  | jq '{scanId,source,dryRun,pushed,resultCount,payloadPreview,cue}' 2>/dev/null || true

echo "-- Push dry-run (findings SARIF)"
curl -sS -X POST "${BASE}/api/v1/scans/${SCAN_ID}/sarif/push" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"source":"findings","policy":"release"}' \
  | jq '{source,dryRun,pushed,resultCount,sarifBytes,cue}' 2>/dev/null || true

echo "OK — Wave 52 SARIF push (live needs GITHUB_TOKEN + dryRun=false + confirmAction=true)"
