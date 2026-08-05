#!/usr/bin/env bash
# Wave 186 — Ed25519-signed air-gap catalog bundle export/import
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

echo "== Wave 186 signed air-gap bundle → ${BASE} =="

echo "-- Seed catalog domains"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/bundle/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false,"domains":["kubescape","gitleaks"]}' \
  | jq '{succeeded,failed}' 2>/dev/null || true

echo "-- Export signed bundle"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/bundle/export-signed" "${HDR[@]}" \
  -o "${TMP}/bundle.json"
jq '{manifestHash,algorithm,keyId,domainCount,wave}' "${TMP}/bundle.json" 2>/dev/null || true

echo "-- Import it back (signature verifies)"
jq '{manifest,signature,publicKeyPem,keyId}' "${TMP}/bundle.json" > "${TMP}/import.json"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/bundle/import-signed" "${HDR[@]}" \
  -H 'Content-Type: application/json' --data-binary "@${TMP}/import.json" \
  | jq '{verified,manifestHash,domainCount}' 2>/dev/null || true

echo "-- Tamper with one domain row and import again (expect HTTP 400)"
jq '.manifest.domains[0].itemCount = 999999' "${TMP}/import.json" > "${TMP}/tampered.json"
curl -sS -o "${TMP}/reject.json" -w 'http=%{http_code}\n' \
  -X POST "${BASE}/api/v1/integrations/airgap/bundle/import-signed" "${HDR[@]}" \
  -H 'Content-Type: application/json' --data-binary "@${TMP}/tampered.json" || true
jq '.' "${TMP}/reject.json" 2>/dev/null || cat "${TMP}/reject.json"

echo "OK — Wave 186 signed bundles (session-key integrity kit, not an HSM / code-signing SaaS)"
