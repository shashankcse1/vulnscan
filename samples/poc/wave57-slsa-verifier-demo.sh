#!/usr/bin/env bash
# Wave 57 — SLSA verifier lite: policy, verify, batch, builders, subject
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

DIGEST="${DIGEST:-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}"

echo "== Wave 57 SLSA verifier lite → ${BASE} =="

echo "-- Policy"
curl -sS "${BASE}/api/v1/supply-chain/attestations/policy" "${HDR[@]}" \
  | jq '{requireSlsaPredicate,requireSubjectDigest,minLevelCue,trustedBuilders,supportedPredicates,cue}' 2>/dev/null || true

ATT='{
  "_type":"https://in-toto.io/Statement/v0.1",
  "predicateType":"https://slsa.dev/provenance/v1",
  "subject":[{"name":"pkg:oci/app","digest":{"sha256":"'"${DIGEST}"'"}}],
  "predicate":{
    "buildDefinition":{"buildType":"https://github.com/actions/workflow"},
    "runDetails":{"builder":{"id":"https://github.com/actions/runner"}}
  }
}'

echo "-- Verify"
curl -sS -X POST "${BASE}/api/v1/supply-chain/attestations/verify" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d "$(jq -n --arg d "$DIGEST" --argjson a "$ATT" '{
    image:("ghcr.io/acme/app@sha256:"+$d),
    requireSubjectDigest:true,
    requireSlsaPredicate:true,
    trustedBuilders:["https://github.com/actions/runner"],
    minLevelCue:2,
    attestationJson:$a
  }')" \
  | jq '{passed,violations,parsed:{slsa,builderId,slsaLevelCue,subjectDigests},cue}' 2>/dev/null || true

echo "-- Batch"
curl -sS -X POST "${BASE}/api/v1/supply-chain/attestations/verify/batch" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d "$(jq -n --arg d "$DIGEST" --argjson a "$ATT" '{
    requireSubjectDigest:true,
    items:[
      {image:("ghcr.io/acme/app@sha256:"+$d), attestationJson:$a},
      {image:("ghcr.io/acme/bad@sha256:"+$d), attestationJson:{}}
    ]
  }')" \
  | jq '{count,passedCount,failedCount,passed,cue}' 2>/dev/null || true

echo "-- Summary / builders / subject"
curl -sS "${BASE}/api/v1/supply-chain/attestations?limit=10" "${HDR[@]}" \
  | jq '{unsignedCount,slsaCueCount,builders:(.builders|length),cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/supply-chain/attestations/builders" "${HDR[@]}" \
  | jq '{count,trustedHits,untrustedHits,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/supply-chain/attestations/subjects/${DIGEST}" "${HDR[@]}" \
  | jq '{digest,count,cue}' 2>/dev/null || true

echo "OK — Wave 57 SLSA verifier lite (not full Sigstore/SLSA reference verifier)"
