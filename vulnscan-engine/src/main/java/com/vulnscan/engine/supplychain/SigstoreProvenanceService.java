package com.vulnscan.engine.supplychain;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.SigstoreAttestationCatalogEntity;
import com.vulnscan.core.entity.SigstoreSyncRunEntity;
import com.vulnscan.core.entity.SigstoreVerificationRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.SigstoreAttestationCatalogRepository;
import com.vulnscan.core.repository.SigstoreSyncRunRepository;
import com.vulnscan.core.repository.SigstoreVerificationRunRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 92 — Sigstore/SLSA provenance control-plane deepen lite.
 * Persisted catalog + bind + evaluate evidence — not full Sigstore reference verifier
 * (no Rekor/Fulcio/TUF crypto trust).
 */
@Service
public class SigstoreProvenanceService {

    private static final String TRUSTED_DIGEST =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String MISMATCH_DIGEST =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    private final SigstoreAttestationCatalogRepository catalogRepository;
    private final SigstoreVerificationRunRepository verificationRepository;
    private final SigstoreSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final SlsaVerifierService slsaVerifierService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public SigstoreProvenanceService(SigstoreAttestationCatalogRepository catalogRepository,
                                     SigstoreVerificationRunRepository verificationRepository,
                                     SigstoreSyncRunRepository syncRunRepository,
                                     ApplicationRepository applicationRepository,
                                     SlsaVerifierService slsaVerifierService,
                                     AuditService auditService) {
        this.catalogRepository = catalogRepository;
        this.verificationRepository = verificationRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.slsaVerifierService = slsaVerifierService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, String q, Boolean bound, Boolean passed, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SigstoreAttestationCatalogEntity e : rowsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (passed != null) {
                if (e.getLastPassed() == null || passed != e.getLastPassed()) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getImageRef()) + " "
                        + nullToEmpty(e.getDigest()) + " " + nullToEmpty(e.getBuilderId()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(view(e, false));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Sigstore attestation catalog — sync/bind/evaluate (Wave 92)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<SigstoreAttestationCatalogEntity> rows = rowsFor(tenantId);
        int bound = 0;
        int evaluated = 0;
        int passed = 0;
        int failed = 0;
        Instant lastSync = null;
        for (SigstoreAttestationCatalogEntity e : rows) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPassed() != null) {
                evaluated++;
                if (Boolean.TRUE.equals(e.getLastPassed())) passed++;
                else failed++;
            }
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        List<SigstoreVerificationRunEntity> runs = verificationsFor(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("attestations", rows.size());
        out.put("bound", bound);
        out.put("evaluated", evaluated);
        out.put("lastPassed", passed);
        out.put("lastFailed", failed);
        out.put("verificationRuns", runs.size());
        out.put("seedSource", catalogRepository.countBySource("SEED"));
        out.put("uploadSource", catalogRepository.countBySource("UPLOAD"));
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentSyncRuns(5));
        out.put("cue", "Sigstore provenance control-plane summary (Wave 92)");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> candidates = seedFixtures();
        String mode = forceSeed ? "forceSeed-lab" : "seed-lab";

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(view(upsert(tenantId, c, "SEED"), false));
            }
            recordSync(tenantId, mode, false, upserted.size(), actor);
            auditService.record("SIGSTORE_CATALOG_SYNC", actor, "SigstoreAttestationCatalog", null,
                    "upserted=" + upserted.size() + " mode=" + mode, tenantId);
        } else {
            recordSync(tenantId, mode, true, 0, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.stream().map(c -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", c.get("name"));
            m.put("imageRef", c.get("imageRef"));
            m.put("digest", c.get("digest"));
            m.put("builderId", c.get("builderId"));
            m.put("cue", c.get("cue"));
            return m;
        }).toList() : upserted);
        out.put("cue", dryRun
                ? "Sigstore catalog sync dry-run — set dryRun:false to persist lab fixtures"
                : "Sigstore attestation catalog synced (lab fixtures)");
        return out;
    }

    @Transactional
    public Map<String, Object> upload(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null) throw new IllegalArgumentException("body required");
        String name = str(body, "name");
        String attestationJson = str(body, "attestationJson");
        if (attestationJson == null && body.get("attestationJson") != null) {
            try {
                attestationJson = mapper.writeValueAsString(body.get("attestationJson"));
            } catch (Exception ignored) {
            }
        }
        if (name == null || name.isBlank()) throw new IllegalArgumentException("name is required");
        if (attestationJson == null || attestationJson.isBlank()) {
            throw new IllegalArgumentException("attestationJson is required");
        }
        name = name.trim().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9._-]", "-");
        Map<String, Object> parsed = AttestationCueParser.parse(attestationJson);
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("name", name);
        c.put("imageRef", str(body, "image") == null ? str(body, "imageRef") : str(body, "image"));
        c.put("digest", firstNonBlank(str(body, "digest"),
                AttestationCueParser.extractDigestFromImage(str(body, "image")),
                firstSubjectDigest(parsed)));
        c.put("predicateType", parsed.get("predicateType"));
        c.put("builderId", parsed.get("builderId"));
        c.put("payloadType", parsed.get("payloadType") == null ? "application/vnd.in-toto+json"
                : parsed.get("payloadType"));
        c.put("subjectCount", subjectCount(parsed));
        c.put("attestationJson", attestationJson);
        c.put("cue", "uploaded");
        SigstoreAttestationCatalogEntity e = upsert(tenantId, c, "UPLOAD");
        auditService.record("SIGSTORE_ATTESTATION_UPLOADED", actor, "SigstoreAttestationCatalog",
                e.getId().toString(), e.getName(), tenantId);
        Map<String, Object> out = view(e, true);
        out.put("cue", "Attestation uploaded to Sigstore catalog");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID catalogId, Map<String, Object> body, UUID tenantId, String actor) {
        SigstoreAttestationCatalogEntity e = catalogRepository.findById(catalogId)
                .orElseThrow(() -> new IllegalArgumentException("Attestation catalog entry not found"));
        UUID applicationId = null;
        boolean autoCreate = body != null && Boolean.parseBoolean(String.valueOf(body.get("autoCreate")));
        if (body != null && body.get("applicationId") != null
                && !String.valueOf(body.get("applicationId")).isBlank()) {
            applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
            if (applicationRepository.findById(applicationId).isEmpty()) {
                throw new IllegalArgumentException("Application not found");
            }
        } else if (autoCreate) {
            ApplicationEntity app = new ApplicationEntity();
            app.setId(UUID.randomUUID());
            app.setName("sigstore-" + e.getName());
            app.setCreatedAt(Instant.now());
            applicationRepository.save(app);
            applicationId = app.getId();
        } else {
            throw new IllegalArgumentException("applicationId or autoCreate required");
        }
        UUID sbomId = null;
        if (body != null && body.get("sbomId") != null && !String.valueOf(body.get("sbomId")).isBlank()) {
            sbomId = UUID.fromString(String.valueOf(body.get("sbomId")));
        }
        e.setApplicationId(applicationId);
        e.setSbomId(sbomId);
        e.setUpdatedAt(Instant.now());
        catalogRepository.save(e);
        auditService.record("SIGSTORE_ATTESTATION_BOUND", actor, "SigstoreAttestationCatalog",
                e.getId().toString(), applicationId.toString(), tenantId);
        Map<String, Object> out = view(e, false);
        out.put("bound", true);
        out.put("cue", "Attestation bound to application");
        return out;
    }

    @Transactional
    public Map<String, Object> evaluate(UUID catalogId, Map<String, Object> body,
                                        UUID tenantId, String actor) {
        SigstoreAttestationCatalogEntity e = catalogRepository.findById(catalogId)
                .orElseThrow(() -> new IllegalArgumentException("Attestation catalog entry not found"));
        Map<String, Object> req = new LinkedHashMap<>();
        if (body != null) req.putAll(body);
        req.putIfAbsent("image", e.getImageRef());
        req.putIfAbsent("digest", e.getDigest());
        req.put("attestationJson", e.getAttestationJson());
        req.putIfAbsent("requireSubjectDigest", true);
        req.putIfAbsent("requireSlsaPredicate", true);
        req.putIfAbsent("trustedBuilders", List.of(
                "https://github.com/actions/runner",
                "https://github.com/slsa-framework/slsa-github-generator"));
        req.putIfAbsent("minLevelCue", 2);

        Map<String, Object> result = slsaVerifierService.verify(req);
        boolean passed = Boolean.TRUE.equals(result.get("passed"));
        @SuppressWarnings("unchecked")
        List<String> violations = result.get("violations") instanceof List<?> l
                ? (List<String>) l : List.of();

        e.setLastPassed(passed);
        e.setLastEvaluatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        catalogRepository.save(e);

        SigstoreVerificationRunEntity run = new SigstoreVerificationRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setCatalogId(e.getId());
        run.setApplicationId(e.getApplicationId());
        if (body != null && body.get("applicationId") != null) {
            try {
                run.setApplicationId(UUID.fromString(String.valueOf(body.get("applicationId"))));
            } catch (Exception ignored) {
            }
        }
        run.setDigest(e.getDigest());
        run.setPassed(passed);
        run.setViolationCount(violations.size());
        try {
            run.setViolationsJson(mapper.writeValueAsString(violations));
            run.setChecksJson(mapper.writeValueAsString(result.get("checks")));
        } catch (Exception ex) {
            run.setViolationsJson("[]");
            run.setChecksJson("[]");
        }
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        verificationRepository.save(run);

        auditService.record("SIGSTORE_ATTESTATION_EVALUATED", actor, "SigstoreAttestationCatalog",
                e.getId().toString(), "passed=" + passed, tenantId);

        Map<String, Object> out = new LinkedHashMap<>(result);
        out.put("catalogId", e.getId().toString());
        out.put("name", e.getName());
        out.put("verificationId", run.getId().toString());
        out.put("cue", "Sigstore catalog attestation evaluated — structural/policy only (Wave 92)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> evaluations(UUID tenantId, UUID applicationId, UUID catalogId, int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        List<SigstoreVerificationRunEntity> rows;
        if (catalogId != null) {
            rows = verificationRepository.findByCatalogIdOrderByCreatedAtDesc(catalogId);
        } else if (applicationId != null) {
            rows = verificationRepository.findByApplicationIdOrderByCreatedAtDesc(applicationId);
        } else {
            rows = verificationsFor(tenantId);
        }
        List<Map<String, Object>> items = new ArrayList<>();
        for (SigstoreVerificationRunEntity r : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("catalogId", r.getCatalogId() == null ? null : r.getCatalogId().toString());
            m.put("applicationId", r.getApplicationId() == null ? null : r.getApplicationId().toString());
            m.put("digest", r.getDigest());
            m.put("passed", r.isPassed());
            m.put("violationCount", r.getViolationCount());
            m.put("at", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            items.add(m);
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Sigstore verification run log (Wave 92)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(UUID tenantId, String format, int limit) {
        int lim = Math.max(1, Math.min(limit, 500));
        List<Map<String, Object>> items = new ArrayList<>();
        StringBuilder csv = new StringBuilder(
                "name,digest,builderId,predicateType,bound,lastPassed,source,attestationSha256\n");
        StringBuilder ndjson = new StringBuilder();
        int n = 0;
        for (SigstoreAttestationCatalogEntity e : rowsFor(tenantId)) {
            Map<String, Object> v = view(e, false);
            items.add(v);
            csv.append(csvEsc(e.getName())).append(',')
                    .append(csvEsc(e.getDigest())).append(',')
                    .append(csvEsc(e.getBuilderId())).append(',')
                    .append(csvEsc(e.getPredicateType())).append(',')
                    .append(e.getApplicationId() != null).append(',')
                    .append(e.getLastPassed()).append(',')
                    .append(csvEsc(e.getSource())).append(',')
                    .append(csvEsc(e.getAttestationSha256())).append('\n');
            try {
                ndjson.append(mapper.writeValueAsString(v)).append('\n');
            } catch (Exception ignored) {
            }
            if (++n >= lim) break;
        }
        String fmt = format == null || format.isBlank() ? "json" : format.toLowerCase(Locale.ROOT);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", fmt);
        out.put("count", items.size());
        switch (fmt) {
            case "csv" -> out.put("csv", csv.toString());
            case "ndjson" -> out.put("ndjson", ndjson.toString());
            default -> out.put("items", items);
        }
        out.put("cue", "Sigstore attestation evidence export (Wave 92) — not Rekor inclusion proofs");
        return out;
    }

    private List<Map<String, Object>> seedFixtures() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(fixture("trusted-gha",
                "ghcr.io/acme/app@sha256:" + TRUSTED_DIGEST,
                TRUSTED_DIGEST,
                "https://github.com/actions/runner",
                statement(TRUSTED_DIGEST, "https://github.com/actions/runner"),
                "Trusted GitHub Actions SLSA v1"));
        out.add(fixture("untrusted-builder",
                "ghcr.io/acme/app@sha256:" + TRUSTED_DIGEST,
                TRUSTED_DIGEST,
                "https://evil.example/builder",
                statement(TRUSTED_DIGEST, "https://evil.example/builder"),
                "Untrusted builder — expect fail"));
        out.add(fixture("subject-mismatch",
                "ghcr.io/acme/app@sha256:" + TRUSTED_DIGEST,
                TRUSTED_DIGEST,
                "https://github.com/actions/runner",
                statement(MISMATCH_DIGEST, "https://github.com/actions/runner"),
                "Subject digest mismatch — expect fail"));
        return out;
    }

    private Map<String, Object> fixture(String name, String image, String digest, String builder,
                                        String attestationJson, String cue) {
        Map<String, Object> parsed = AttestationCueParser.parse(attestationJson);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("imageRef", image);
        m.put("digest", digest);
        m.put("builderId", builder);
        m.put("predicateType", parsed.get("predicateType"));
        m.put("payloadType", "application/vnd.in-toto+json");
        m.put("subjectCount", subjectCount(parsed));
        m.put("attestationJson", attestationJson);
        m.put("cue", cue);
        return m;
    }

    private static String statement(String subjectDigest, String builderId) {
        return """
                {
                  "_type":"https://in-toto.io/Statement/v0.1",
                  "predicateType":"https://slsa.dev/provenance/v1",
                  "subject":[{"name":"pkg:oci/app","digest":{"sha256":"%s"}}],
                  "predicate":{
                    "buildDefinition":{"buildType":"https://github.com/actions/workflow"},
                    "runDetails":{"builder":{"id":"%s"}}
                  }
                }
                """.formatted(subjectDigest, builderId).trim();
    }

    private SigstoreAttestationCatalogEntity upsert(UUID tenantId, Map<String, Object> c, String source) {
        String name = String.valueOf(c.get("name")).trim().toLowerCase(Locale.ROOT);
        SigstoreAttestationCatalogEntity e = findByName(tenantId, name)
                .orElseGet(SigstoreAttestationCatalogEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setName(name);
        }
        e.setTenantId(tenantId);
        e.setImageRef(c.get("imageRef") == null ? null : String.valueOf(c.get("imageRef")));
        e.setDigest(c.get("digest") == null ? null : String.valueOf(c.get("digest")));
        e.setPredicateType(c.get("predicateType") == null ? null : String.valueOf(c.get("predicateType")));
        e.setBuilderId(c.get("builderId") == null ? null : String.valueOf(c.get("builderId")));
        e.setPayloadType(c.get("payloadType") == null ? null : String.valueOf(c.get("payloadType")));
        Object sc = c.get("subjectCount");
        e.setSubjectCount(sc instanceof Number n ? n.intValue() : 0);
        String json = String.valueOf(c.get("attestationJson"));
        e.setAttestationJson(json);
        e.setAttestationSha256(sha256Hex(json));
        e.setSource(source);
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return catalogRepository.save(e);
    }

    private java.util.Optional<SigstoreAttestationCatalogEntity> findByName(UUID tenantId, String name) {
        if (tenantId != null) {
            var t = catalogRepository.findByTenantIdAndName(tenantId, name);
            if (t.isPresent()) return t;
        }
        return catalogRepository.findByName(name);
    }

    private List<SigstoreAttestationCatalogEntity> rowsFor(UUID tenantId) {
        if (tenantId == null) return catalogRepository.findAllByOrderByNameAsc();
        List<SigstoreAttestationCatalogEntity> t = catalogRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return catalogRepository.findAllByOrderByNameAsc();
    }

    private List<SigstoreVerificationRunEntity> verificationsFor(UUID tenantId) {
        if (tenantId == null) return verificationRepository.findAllByOrderByCreatedAtDesc();
        List<SigstoreVerificationRunEntity> t =
                verificationRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return verificationRepository.findAllByOrderByCreatedAtDesc();
    }

    private void recordSync(UUID tenantId, String mode, boolean dryRun, int upserted, String actor) {
        SigstoreSyncRunEntity r = new SigstoreSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private List<Map<String, Object>> recentSyncRuns(int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (SigstoreSyncRunEntity r : syncRunRepository.findAllByOrderByCreatedAtDesc()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("at", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private Map<String, Object> view(SigstoreAttestationCatalogEntity e, boolean withJson) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("name", e.getName());
        m.put("imageRef", e.getImageRef());
        m.put("digest", e.getDigest());
        m.put("predicateType", e.getPredicateType());
        m.put("builderId", e.getBuilderId());
        m.put("payloadType", e.getPayloadType());
        m.put("subjectCount", e.getSubjectCount());
        m.put("attestationSha256", e.getAttestationSha256());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("sbomId", e.getSbomId() == null ? null : e.getSbomId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("lastPassed", e.getLastPassed());
        m.put("lastEvaluatedAt", e.getLastEvaluatedAt() == null ? null : e.getLastEvaluatedAt().toString());
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        if (withJson) m.put("attestationJson", e.getAttestationJson());
        return m;
    }

    @SuppressWarnings("unchecked")
    private static int subjectCount(Map<String, Object> parsed) {
        Object d = parsed.get("subjectDigests");
        if (d instanceof List<?> l) return l.size();
        return 0;
    }

    @SuppressWarnings("unchecked")
    private static String firstSubjectDigest(Map<String, Object> parsed) {
        Object d = parsed.get("subjectDigests");
        if (d instanceof List<?> l && !l.isEmpty()) return String.valueOf(l.get(0));
        return null;
    }

    private static String sha256Hex(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            return null;
        }
    }

    private static String firstNonBlank(String... vals) {
        if (vals == null) return null;
        for (String v : vals) {
            if (v != null && !v.isBlank()) return v.trim();
        }
        return null;
    }

    private static String str(Map<String, Object> m, String key) {
        if (m == null || m.get(key) == null) return null;
        if (m.get(key) instanceof Map<?, ?> || m.get(key) instanceof List<?>) {
            try {
                return new ObjectMapper().writeValueAsString(m.get(key));
            } catch (Exception e) {
                return String.valueOf(m.get(key));
            }
        }
        String s = String.valueOf(m.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static String csvEsc(String s) {
        if (s == null) return "";
        if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }
}
