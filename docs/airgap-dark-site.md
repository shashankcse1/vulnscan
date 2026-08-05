# Dark-site runbook — air-gap catalog appliance

Operator runbook for moving VulnScan catalog data across an air gap with a signed bundle. This is a
sneakernet kit built from live checks against your own appliance — it is not an accreditation, not a
certification, and not a commercial air-gap sync service.

Two hosts are involved:

- **Staging host** — has (limited, controlled) network access to upstream catalog sources.
- **Dark site** — no route to the internet. Receives bundles on removable media only.

Wave 188 exposes the readiness view for both:

- `GET /api/v1/integrations/airgap/dark-site/plan` — probes the appliance and reports which steps are
  ready and which are still blocked.
- `POST /api/v1/integrations/airgap/dark-site/validate` — executes each check and returns
  `stepResults[{id, ok, detail}]` plus `overallPass`.

## Checks

| Step id | What it proves | How it is executed |
| --- | --- | --- |
| `signing-key` | The appliance can produce and verify an Ed25519 signature | Generates the session key if needed, signs a probe digest, verifies it with the public key |
| `catalog-appliance` | At least one catalog domain is seeded locally | Probes every registered catalog sync service and counts `ready + seeded` |
| `freshness-sla` | No domain has aged past its `maxAgeDays` window | Recomputes `FRESH`/`STALE`/`MISSING` from `last_verified_at` |
| `warehouse-dir` | Signed bundles can be written to the configured media | Creates the directory, writes and deletes a probe file |

`overallPass` is true only when every step passes. A failing step's `detail` carries the observed
reason (missing catalog, stale domain list, unwritable mount point).

## Trust roots + dual-host kit (Waves 210 / 219)

Durable staging `keyId` + PEM allowlist, sneakernet transfer receipts (`export → warehouse`), and a
dual-host deny demo live under:

```bash
./samples/reference/airgap-dual-host/run-dual-host.sh
# STAGING_URL=… DARK_URL=… for true cross-host; same-host deny demo works alone
```

Import of a non-allowlisted `keyId` must fail closed when trust roots exist. Not HSM / not Rekor.

Offline capsule verify on an air-gapped laptop (Wave 234):

```bash
./samples/poc/capsule-verify.sh --local path/to/export.json
```

## Procedure

### 1. Staging host — seed and verify catalogs

```bash
curl -sS -X POST "$VULNSCAN_URL/api/v1/integrations/airgap/bundle/sync" \
  -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}'
```

A successful domain sync stamps `last_verified_at`, sets `freshness_status=FRESH` and applies the
default 7-day SLA. Confirm nothing is already stale:

```bash
curl -sS "$VULNSCAN_URL/api/v1/integrations/airgap/freshness" -H "X-API-Key: $VULNSCAN_API_KEY"
```

Re-seed any domain reported `STALE` or `MISSING` before continuing — the bundle is only as fresh as
the domains it carries.

### 2. Staging host — export a signed bundle

```bash
curl -sS -X POST "$VULNSCAN_URL/api/v1/integrations/airgap/bundle/export-signed" \
  -H "X-API-Key: $VULNSCAN_API_KEY" -o bundle.json
```

`bundle.json` contains the manifest, its `manifestHash` (SHA-256 over the canonical, key-sorted,
domain-sorted JSON encoding of the domain rows), the Ed25519 `signature` over those hash bytes, the
`keyId` and the `publicKeyPem`. Record the hash and key id out of band — reading them back off the
same file only proves the file is self-consistent.

### 3. Transfer

Copy `bundle.json` to removable media. The file is plain JSON: no binary blobs, no executables. Scan
the media on the dark-site side according to your own media-handling policy before mounting it.

### 4. Dark site — import and verify

```bash
curl -sS -X POST "$VULNSCAN_URL/api/v1/integrations/airgap/bundle/import-signed" \
  -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' \
  --data-binary @bundle.json
```

The importer recomputes the canonical hash from the manifest it received and verifies the signature
over it. Any edit to the domain rows — a changed `itemCount`, an added domain, a reordered field —
changes the hash and the request is rejected with HTTP 400 and
`{"error":"signature verification failed"}`. Compare the returned `manifestHash` against the value
you recorded in step 2 before trusting the import.

If the bundle was signed by a key this appliance has already seen, `publicKeyPem` may be omitted and
the key looked up by `keyId`. Supplying the PEM explicitly is preferred: it makes the trust decision
visible at the call site.

### 5. Dark site — warehouse the bundle

```bash
curl -sS -X POST "$VULNSCAN_URL/api/v1/integrations/airgap/warehouse/store" \
  -H "X-API-Key: $VULNSCAN_API_KEY"
```

The bundle is written to `vulnscan.airgap.warehouse-dir` (default
`${java.io.tmpdir}/vulnscan-airgap-warehouse`) and becomes the active entry; the previous entry stays
on disk as the rollback target. Point this at durable, backed-up storage on a real deployment.

### 6. Rollback

`GET /api/v1/integrations/airgap/warehouse/diff` shows the active and previous hashes and whether a
rollback target exists.

```bash
# dry run (default): re-verifies the previous file's signature, changes nothing
curl -sS -X POST "$VULNSCAN_URL/api/v1/integrations/airgap/warehouse/rollback" \
  -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' -d '{}'

# execute: re-imports the previous signed bundle and flips the active entry back
curl -sS -X POST "$VULNSCAN_URL/api/v1/integrations/airgap/warehouse/rollback" \
  -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' -d '{"dryRun":false}'
```

Rollback goes through the same signature verification path as a fresh import, so a warehouse file
that was tampered with on disk cannot be reapplied.

## Key handling

The signing key is generated per process and held in memory; the public key is persisted on every
signed bundle row so past exports stay verifiable. Restarting the appliance rotates the key, which
means bundles exported before a restart must carry their own `publicKeyPem` to be re-imported. For a
long-lived trust root, sign bundles with your existing offline signing infrastructure and treat this
key as a transfer-integrity check rather than a provenance claim.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `signature verification failed` | Manifest edited in transit, wrong public key, or bundle exported by a different (restarted) appliance |
| `publicKeyPem is required (no stored key for keyId=…)` | First import on this appliance — include the PEM from the bundle |
| `warehouse dir not writable` | Media not mounted, mounted read-only, or the process lacks write permission |
| `freshness-sla` fails with `openStale>0` | Domains aged past `maxAgeDays` — re-seed on the staging host and re-export |
| `no previous warehouse bundle to roll back to` | Only one bundle stored so far |
