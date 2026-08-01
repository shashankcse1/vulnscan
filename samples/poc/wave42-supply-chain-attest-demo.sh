#!/usr/bin/env bash
# Wave 42 — supply-chain attest lite: SLSA cues, SBOM freshness policy, registry CVE trend
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 42 supply-chain attest → ${BASE} =="

echo "-- Analysis policy maxSbomAgeDays"
curl -sS -X PUT "${BASE}/api/v1/analysis/policy" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"maxCritical":0,"maxHigh":5,"maxSbomAgeDays":30}' \
  | jq '{maxSbomAgeDays,maxCritical,cue}' 2>/dev/null || true

echo "-- Supply-chain attestations summary"
curl -sS "${BASE}/api/v1/supply-chain/attestations" "${HDR[@]}" \
  | jq '{unsignedCount,slsaCueCount,digestOnlyCount,bySubCategory,cue}' 2>/dev/null || true

echo "-- PROVENANCE scan with attestationJson cue"
ATT='{"predicateType":"https://slsa.dev/provenance/v1","predicate":{"builder":{"id":"https://github.com/actions"},"buildType":"https://slsa.dev/github"}}'
SCAN=$(curl -sS -X POST "${BASE}/api/v1/scans" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d "{\"targetType\":\"PROVENANCE\",\"target\":\"ghcr.io/demo/app@sha256:deadbeef\",\"wait\":true,\"options\":{\"attestationJson\":$(echo "$ATT" | jq -c . | jq -Rs .)}}")
echo "$SCAN" | jq '{id,status,findingCount}' 2>/dev/null || true

echo "-- Registry project CVE trend (if projects exist)"
PID=$(curl -sS "${BASE}/api/v1/registries/projects" "${HDR[@]}" | jq -r '.[0].id // empty' 2>/dev/null || true)
if [[ -n "${PID:-}" ]]; then
  curl -sS "${BASE}/api/v1/registries/projects/${PID}/vulnerabilities/trend" "${HDR[@]}" \
    | jq '{projectId,currentScanId,priorScanId,delta,cue}' 2>/dev/null || true
else
  echo "(no registry projects yet — create via Harbor-lite UI/API)"
fi

echo "OK — Wave 42 supply-chain attest"
