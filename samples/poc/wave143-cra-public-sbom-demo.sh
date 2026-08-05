#!/usr/bin/env bash
# Wave 143 — CRA Art.20 public product SBOM download lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 143 CRA public SBOM → ${BASE} =="

echo "-- Admin sync (forceSeed SBOM documents for ACTIVE products)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/public-sboms/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{upserted:(.publicSbom.upserted//.upserted),seed:(.publicSbom.seedProducts//.seedProducts),cue:(.publicSbom.cue//.cue)}' 2>/dev/null || true

echo "-- Admin publish (all seeded SBOMs)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/public-sboms/publish" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false}' \
  | jq '{published:(.publicSbom.published//.published),ids:(.publicSbom.productRemoteIds//.productRemoteIds)}' 2>/dev/null || true

echo "-- Admin summary"
curl -sS "${BASE}/api/v1/compliance/cra/public-sboms/summary" "${HDR[@]}" \
  | jq '{published:(.publicSbom.published//.published),components:(.publicSbom.totalComponents//.totalComponents),wave:(.publicSbom.wave//.wave)}' 2>/dev/null || true

echo "-- Public SBOM list (no API key required when GET /api/v1/public/cra is permitted)"
curl -sS "${BASE}/api/v1/public/cra/sboms" \
  | jq '{count:(.publicSbom.count//.count),first:(.publicSbom.items//.items//[])[0]|{productRemoteId,format,version,componentCount}}' 2>/dev/null || true

REMOTE_ID=$(curl -sS "${BASE}/api/v1/public/cra/sboms" \
  | jq -r '(.publicSbom.items//.items//[])[0].productRemoteId // empty' 2>/dev/null || true)

if [[ -n "${REMOTE_ID:-}" ]]; then
  echo "-- Full SBOM document ${REMOTE_ID}"
  curl -sS "${BASE}/api/v1/public/cra/sboms/${REMOTE_ID}" \
    | jq '{product:(.publicSbom.productRemoteId//.productRemoteId),format:(.publicSbom.format//.format),components:(.publicSbom.componentCount//.componentCount),hasDoc:(.publicSbom.document!=null)}' 2>/dev/null || true
fi

echo "-- vulnscan-server CycloneDX document"
curl -sS "${BASE}/api/v1/public/cra/sboms/vulnscan-server" \
  | jq '{format:(.publicSbom.format//.format),bomFormat:(.publicSbom.document.bomFormat//.document.bomFormat),componentCount:(.publicSbom.componentCount//.componentCount)}' 2>/dev/null || true

echo "-- edge-gateway-fw SPDX document"
curl -sS "${BASE}/api/v1/public/cra/sboms/edge-gateway-fw" \
  | jq '{format:(.publicSbom.format//.format),spdxVersion:(.publicSbom.document.spdxVersion//.document.spdxVersion),packages:((.publicSbom.document.packages//.document.packages//[])|length)}' 2>/dev/null || true

echo "OK — Wave 143 CRA public SBOM lite (not full SBOM exchange network / not Dependency-Track SaaS)"
echo "UI: Settings → Sync public SBOMs / Publish CRA SBOM"
