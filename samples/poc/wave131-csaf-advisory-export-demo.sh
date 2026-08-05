#!/usr/bin/env bash
# Wave 131 — CSAF 2.0 advisory export lite for CRA Art.10
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 131 CSAF advisory export → ${BASE} =="

echo "-- Sync lab CSAF advisories (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/csaf/advisories/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{upserted: .csafExport.upserted, mode: .csafExport.mode, cue: .csafExport.cue}' 2>/dev/null || true

echo "-- Generate CSAF VEX from CVE"
curl -sS -X POST "${BASE}/api/v1/compliance/csaf/advisories/generate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"category":"CSAF_VEX","cve":"CVE-2024-3094","dryRun":false}' \
  | jq '{generated: .csafExport.generated, trackingId: .csafExport.advisory.trackingId, cue: .csafExport.cue}' 2>/dev/null || true

ADVISORY_ID=$(curl -sS "${BASE}/api/v1/compliance/csaf/advisories?limit=1" "${HDR[@]}" \
  | jq -r '.csafExport.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${ADVISORY_ID:-}" ]]; then
  echo "-- Export CSAF document"
  curl -sS "${BASE}/api/v1/compliance/csaf/advisories/${ADVISORY_ID}/export" "${HDR[@]}" \
    | jq '{trackingId: .csafExport.document.document.tracking.id, title: .csafExport.document.document.title, cveCount: (.csafExport.document.vulnerabilities|length), cue: .csafExport.cue}' 2>/dev/null || true

  echo "-- Publish dry-run (no ENISA HTTP)"
  curl -sS -X POST "${BASE}/api/v1/compliance/csaf/advisories/${ADVISORY_ID}/publish" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{}' \
    | jq '{dryRun: .csafExport.dryRun, wouldPublish: .csafExport.wouldPublish, cue: .csafExport.cue}' 2>/dev/null || true
fi

echo "-- Summary + provider-metadata"
curl -sS "${BASE}/api/v1/compliance/csaf/advisories/summary" "${HDR[@]}" \
  | jq '{total: .csafExport.total, draft: .csafExport.draft, published: .csafExport.published, wave: .csafExport.wave, cue: .csafExport.cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/csaf/provider-metadata" "${HDR[@]}" \
  | jq '{publisher: .csafExport.publisher, provider_metadata_version: .csafExport.provider_metadata_version, cue: .csafExport.cue}' 2>/dev/null || true
curl -sS "${BASE}/.well-known/csaf/provider-metadata.json" "${HDR[@]}" \
  | jq '{namespace: .csafExport.publisher.namespace, list_url: .csafExport.list_url}' 2>/dev/null || true

echo "OK — Wave 131 CSAF advisory export lite (not ENISA EVD submission SaaS / not full CSAF provider network / not Transparenz clone)"
echo "UI: Settings → Sync CSAF / Generate CSAF advisory"
