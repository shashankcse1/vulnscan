#!/usr/bin/env bash
# Wiz/Falcon control-plane golden path — offline inventory + EDR ingest + CNAPP cues.
set -euo pipefail

VULNSCAN_URL="${VULNSCAN_URL:-http://localhost:8080}"
VULNSCAN_API_KEY="${VULNSCAN_API_KEY:-change-me}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HDR=(-H "X-API-Key: $VULNSCAN_API_KEY" -H "Content-Type: application/json")

echo "== 1) Ingest cloud inventory fixture =="
curl -sS -X POST "$VULNSCAN_URL/api/v1/inventory/ingest" "${HDR[@]}" \
  --data-binary @"$ROOT/samples/cloud/inventory-fixture.json" | tee /tmp/vulnscan-inventory-ingest.json
echo

echo "== 2) Enrich graph (idempotent if enrich:true already ran) =="
curl -sS -X POST "$VULNSCAN_URL/api/v1/inventory/graph/enrich" "${HDR[@]}" -d '{}' | tee /tmp/vulnscan-enrich.json
echo

echo "== 3) Ingest EDR sample (covers api-host; leaves web-public uncovered) =="
curl -sS -X POST "$VULNSCAN_URL/api/v1/edr/ingest?format=crowdstrike" "${HDR[@]}" \
  --data-binary @"$ROOT/samples/edr/crowdstrike-ingest.json" | tee /tmp/vulnscan-edr-ingest.json
echo

echo "== 4) Enrich + toxic path evaluate =="
curl -sS -X POST "$VULNSCAN_URL/api/v1/cnapp/toxic-paths/evaluate" "${HDR[@]}" -d '{}' | head -c 2000
echo

echo "== 5) CNAPP cues =="
echo "-- attack paths --"
curl -sS "$VULNSCAN_URL/api/v1/cnapp/attack-paths?limit=5" -H "X-API-Key: $VULNSCAN_API_KEY" | head -c 2500
echo
echo "-- issues --"
curl -sS "$VULNSCAN_URL/api/v1/cnapp/issues" -H "X-API-Key: $VULNSCAN_API_KEY" | head -c 2500
echo
echo "-- CIEM risky principals --"
curl -sS "$VULNSCAN_URL/api/v1/cnapp/ciem/risky-principals?limit=5" -H "X-API-Key: $VULNSCAN_API_KEY"
echo
echo "-- DSPM summary --"
curl -sS "$VULNSCAN_URL/api/v1/cnapp/dspm/summary?limit=10" -H "X-API-Key: $VULNSCAN_API_KEY"
echo
echo "-- uncovered public compute --"
curl -sS "$VULNSCAN_URL/api/v1/cnapp/edr/uncovered-compute?limit=10" -H "X-API-Key: $VULNSCAN_API_KEY"
echo
echo "-- EDR coverage (includes uncovered + ZTA cues) --"
curl -sS "$VULNSCAN_URL/api/v1/edr/coverage" -H "X-API-Key: $VULNSCAN_API_KEY" | head -c 2000
echo
echo "-- snapshot mount discovery (operator RO mounts under /mnt) --"
curl -sS "$VULNSCAN_URL/api/v1/cnapp/snapshot-agentless/mounts" -H "X-API-Key: $VULNSCAN_API_KEY"
echo

echo "-- access summary (authorization graph over inventory CIEM edges — not Veza/Wiz Identity SaaS) --"
curl -sS "$VULNSCAN_URL/api/v1/cnapp/access/summary" -H "X-API-Key: $VULNSCAN_API_KEY"
echo
echo "-- access who-can (principals with a path to pii-demo, the fixture's public+PII bucket) --"
curl -sS "$VULNSCAN_URL/api/v1/cnapp/access/who-can?resource=pii-demo&limit=10" -H "X-API-Key: $VULNSCAN_API_KEY"
echo
echo "-- access paths (multi-hop authorization path: AdminRole -> pii-demo) --"
curl -sS "$VULNSCAN_URL/api/v1/cnapp/access/paths?from=AdminRole&to=pii-demo&limit=10" -H "X-API-Key: $VULNSCAN_API_KEY"
echo
echo "-- CIEM non-human identities --"
curl -sS "$VULNSCAN_URL/api/v1/cnapp/ciem/nhi?limit=10" -H "X-API-Key: $VULNSCAN_API_KEY"
echo
echo "-- CIEM trusts (cross-account / assume-role) --"
curl -sS "$VULNSCAN_URL/api/v1/cnapp/ciem/trusts?limit=10" -H "X-API-Key: $VULNSCAN_API_KEY"
echo
echo "-- access issues (ACCESS_PATH category) --"
curl -sS "$VULNSCAN_URL/api/v1/cnapp/access/issues?limit=10" -H "X-API-Key: $VULNSCAN_API_KEY"
echo

echo "== 6) Open-source runtime ingest (Falco + osquery) =="
curl -sS -X POST "$VULNSCAN_URL/api/v1/runtime/falco/ingest" "${HDR[@]}" \
  --data-binary @"$ROOT/samples/runtime/falco-events.json"
echo
curl -sS -X POST "$VULNSCAN_URL/api/v1/runtime/osquery/ingest" "${HDR[@]}" \
  --data-binary @"$ROOT/samples/runtime/osquery-results.json"
echo
curl -sS "$VULNSCAN_URL/api/v1/runtime/summary" -H "X-API-Key: $VULNSCAN_API_KEY"
echo

echo "== 7) Toxic paths after Falco (public × falco-alert) =="
curl -sS -X POST "$VULNSCAN_URL/api/v1/cnapp/toxic-paths/evaluate" "${HDR[@]}" -d '{}' | head -c 2000
echo

echo "== 8) Optional IMPORT / Prowler samples (reference — not executed) =="
echo "IMPORT Prowler JSON: POST /api/v1/imports {\"target\":\"samples/cloud/prowler-sample.json\",\"format\":\"prowler\"}"
echo "IMPORT Falco JSON: POST /api/v1/imports {\"target\":\"samples/runtime/falco-events.json\",\"format\":\"falco\"}"
echo "IMPORT SARIF / Semgrep / Trivy / Grype: POST /api/v1/imports target=samples/import/{sarif,semgrep,trivy,grype}-sample.json format={sarif,semgrep,trivy,grype}"
echo "AGENT_GAP manifest (offline, no cluster): POST /scans targetType=AGENT_GAP target=samples/agent-gap/{falco-daemonset,ai-agent-deploy}.yaml"
echo "Live Prowler (if installed): POST /api/v1/compliance/prowler {\"provider\":\"aws\",\"region\":\"us-east-1\"}"
echo "kube-hunter (noisy, opt-in): POST /scans targetType=KUBERNETES target=current options.kubeHunter=true"
echo "Live AGENT_GAP: POST /scans targetType=AGENT_GAP target=current"
echo "Continuous env: VULNSCAN_CONTINUOUS_IAC / VULNSCAN_CONTINUOUS_CLOUD_ZT / VULNSCAN_CONTINUOUS_AGENT_GAP"

echo
echo "== 9) IMPORT samples — Prowler CSPM + kube-hunter attack-surface (actually run, via POST /api/v1/imports) =="
echo "-- IMPORT prowler-sample.json (offline CSPM, no AWS creds needed) --"
curl -sS -X POST "$VULNSCAN_URL/api/v1/imports" "${HDR[@]}" \
  -d "{\"target\":\"$ROOT/samples/cloud/prowler-sample.json\",\"format\":\"prowler\",\"wait\":true}" \
  | head -c 1200
echo
echo "-- IMPORT kube-hunter-sample.json (dedicated kube-hunter importer — attack-surface findings) --"
curl -sS -X POST "$VULNSCAN_URL/api/v1/imports" "${HDR[@]}" \
  -d "{\"target\":\"$ROOT/samples/k8s/kube-hunter-sample.json\",\"format\":\"kube-hunter\",\"wait\":true}" \
  | head -c 1200
echo

echo "== 10) IMPORT samples — SARIF / Semgrep / Trivy / Grype (offline, no external tools) =="
for fmt_file in "sarif:sarif-sample.json" "semgrep:semgrep-sample.json" "trivy:trivy-sample.json" "grype:grype-sample.json"; do
  fmt="${fmt_file%%:*}"
  file="${fmt_file##*:}"
  echo "-- IMPORT samples/import/$file (format=$fmt) --"
  curl -sS -X POST "$VULNSCAN_URL/api/v1/imports" "${HDR[@]}" \
    -d "{\"target\":\"$ROOT/samples/import/$file\",\"format\":\"$fmt\",\"wait\":true}" \
    | head -c 800
  echo
done

echo "== 11) AGENT_GAP offline manifest scans (no live cluster needed) =="
echo "-- Falco DaemonSet manifest (expect: agent present / healthy) --"
curl -sS -X POST "$VULNSCAN_URL/api/v1/scans" "${HDR[@]}" \
  -d "{\"targetType\":\"AGENT_GAP\",\"target\":\"$ROOT/samples/agent-gap/falco-daemonset.yaml\",\"wait\":true}" \
  | head -c 800
echo
echo "-- AI agent deployment manifest (expect: AI agent posture gap — shell tools, no visible auth) --"
curl -sS -X POST "$VULNSCAN_URL/api/v1/scans" "${HDR[@]}" \
  -d "{\"targetType\":\"AGENT_GAP\",\"target\":\"$ROOT/samples/agent-gap/ai-agent-deploy.yaml\",\"wait\":true}" \
  | head -c 800
echo

echo
echo "Done. Open Issues + Access + Runtime + Compliance + EDR pages. VPC control-plane demo — not Wiz/Falcon SaaS parity."
echo "Access graph note: /cnapp/access/* and /cnapp/ciem/* are an authorization graph over inventory CIEM edges — not Veza or Wiz Identity SaaS."
echo "Optional FS worker: mount RO snap at /mnt/vulnscan-snap-* then POST /cnapp/snapshot-agentless/scan-fs"
