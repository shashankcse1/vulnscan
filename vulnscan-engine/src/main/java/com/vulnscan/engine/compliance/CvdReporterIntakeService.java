package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.CvdIntakeSubmissionEntity;
import com.vulnscan.core.entity.CvdSyncRunEntity;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.CvdIntakeSubmissionRepository;
import com.vulnscan.core.repository.CvdSyncRunEntityRepository;
import com.vulnscan.engine.audit.AuditService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 144 — CVD / vulnerability reporter intake lite (CRA Art.14 public form API).
 * Not bug-bounty platform / not HackerOne / not email MTA.
 */
@Service
public class CvdReporterIntakeService {

    public static final String CUE =
            "CVD reporter intake lite — not bug-bounty platform / not HackerOne / not email MTA";
    public static final int STATUS_WAVE = 280;

    private static final List<String> ALLOWED_SEVERITIES =
            List.of("CRITICAL", "HIGH", "MEDIUM", "LOW");

    private static final Logger log = LoggerFactory.getLogger(CvdReporterIntakeService.class);
    private static final SecureRandom TOKEN_RANDOM = new SecureRandom();
    private final ObjectMapper mapper = new ObjectMapper();

    private final CvdIntakeSubmissionRepository submissionRepository;
    private final CvdSyncRunEntityRepository syncRunRepository;
    private final CvdDisclosureService cvdDisclosureService;
    private final CraProductRepository productRepository;
    private final AuditService auditService;

    public CvdReporterIntakeService(CvdIntakeSubmissionRepository submissionRepository,
                                    CvdSyncRunEntityRepository syncRunRepository,
                                    CvdDisclosureService cvdDisclosureService,
                                    @Autowired(required = false) CraProductRepository productRepository,
                                    AuditService auditService) {
        this.submissionRepository = submissionRepository;
        this.syncRunRepository = syncRunRepository;
        this.cvdDisclosureService = cvdDisclosureService;
        this.productRepository = productRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> reportMeta(UUID tenantId) {
        List<Map<String, Object>> products = new ArrayList<>();
        if (productRepository != null) {
            for (CraProductEntity p : productsFor(tenantId)) {
                if (!"ACTIVE".equals(p.getStatus())) continue;
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("remoteId", p.getRemoteId());
                m.put("name", p.getName());
                m.put("version", p.getVersion());
                products.add(m);
            }
        }

        Map<String, Object> policy = cvdDisclosureService.policy();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("allowedSeverities", ALLOWED_SEVERITIES);
        out.put("products", products);
        out.put("productsCount", products.size());
        out.put("policyLink", "/api/v1/public/cra/disclosure-policy");
        out.put("disclosurePolicyLink", "/api/v1/public/cra/disclosure-policy");
        out.put("acknowledgeHours", policy.get("acknowledgeHours"));
        out.put("criticalFixHours", policy.get("criticalFixHours"));
        out.put("rateLimitCue", "Per-IP rate limit may apply; triage heuristics lab-only — not production abuse protection");
        out.put("wave", 144);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> submitReport(Map<String, Object> body, UUID tenantId) {
        if (body == null || body.get("title") == null) {
            throw new IllegalArgumentException("title is required");
        }
        String title = String.valueOf(body.get("title")).trim();
        if (title.isBlank()) throw new IllegalArgumentException("title is required");

        boolean dryRun = body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String description = body.get("description") == null
                ? (body.get("detail") == null ? null : String.valueOf(body.get("detail")).trim())
                : String.valueOf(body.get("description")).trim();
        String cve = body.get("cve") == null ? null
                : String.valueOf(body.get("cve")).trim().toUpperCase(Locale.ROOT);
        String severity = normalizeSeverity(body.get("severity"));
        String productRemoteId = body.get("productRemoteId") == null ? null
                : String.valueOf(body.get("productRemoteId")).trim();
        String reporterEmail = body.get("reporterEmail") == null ? null
                : String.valueOf(body.get("reporterEmail")).trim().toLowerCase(Locale.ROOT);
        String emailHash = hashReporterEmail(reporterEmail);

        Instant now = Instant.now();
        String remoteId = "intake-" + now.toEpochMilli();

        Map<String, Object> preview = submissionView(null, remoteId, title, cve, severity,
                productRemoteId, "RECEIVED", null, description, emailHash, now);

        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", true);
            out.put("wouldCreate", true);
            out.put("wouldIssueTrackingToken", true);
            out.put("submission", preview);
            out.put("wave", STATUS_WAVE);
            out.put("cue", "Would open CVD case with status RECEIVED (dry-run)");
            return out;
        }

        String trackingToken = generateTrackingToken();
        String trackingTokenHash = hashToken(trackingToken);

        CvdIntakeSubmissionEntity entity = new CvdIntakeSubmissionEntity();
        entity.setId(UUID.randomUUID());
        entity.setTenantId(tenantId);
        entity.setRemoteId(remoteId);
        entity.setReporterEmailHash(emailHash);
        entity.setReporterChannel("FORM");
        entity.setTitle(title);
        entity.setCve(cve);
        entity.setSeverity(severity);
        entity.setProductRemoteId(productRemoteId);
        entity.setStatus("RECEIVED");
        entity.setDetail(encodeDetailWithTrackingHash(description, trackingTokenHash));
        entity.setCreatedAt(now);
        submissionRepository.save(entity);

        UUID caseId = openCvdCase(title, description, cve, severity, productRemoteId, tenantId);
        entity.setCaseId(caseId);
        submissionRepository.save(entity);

        log.info("CVD intake submission created remoteId={} caseId={} reporterHash={}",
                remoteId, caseId, redactHash(emailHash));

        auditService.record("CVD_INTAKE_SUBMIT", "public-reporter", "CvdIntakeSubmission",
                entity.getId().toString(),
                "remoteId=" + remoteId + " caseId=" + caseId, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", false);
        out.put("created", true);
        out.put("submissionId", entity.getId().toString());
        out.put("remoteId", remoteId);
        out.put("caseId", caseId == null ? null : caseId.toString());
        out.put("status", entity.getStatus());
        out.put("trackingToken", trackingToken);
        out.put("submission", submissionView(entity.getId(), remoteId, title, cve, severity,
                productRemoteId, entity.getStatus(), caseId, description, emailHash, now));
        out.put("wave", STATUS_WAVE);
        out.put("cue", CUE);
        return out;
    }

    /** Wave 280/287 — redacted public status lookup by opaque tracking token (hash-only storage). */
    @Transactional(readOnly = true)
    public Map<String, Object> publicStatus(String token, UUID tenantId) {
        return publicStatus(token, tenantId, "en");
    }

    @Transactional(readOnly = true)
    public Map<String, Object> publicStatus(String token, UUID tenantId, String lang) {
        if (token == null || token.isBlank()) {
            throw new IllegalArgumentException("tracking token not found");
        }
        String hash = hashToken(token.trim());
        CvdIntakeSubmissionEntity found = null;
        for (CvdIntakeSubmissionEntity s : submissionsFor(tenantId)) {
            if (hash.equals(extractTrackingTokenHash(s.getDetail()))) {
                found = s;
                break;
            }
        }
        if (found == null) {
            throw new IllegalArgumentException("tracking token not found");
        }

        Map<String, Object> policy = cvdDisclosureService.policy();
        String normalized = EuCounselPackService.normalizeLang(lang);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", found.getStatus());
        out.put("triageStatus", found.getTriageStatus());
        out.put("productRemoteId", found.getProductRemoteId());
        out.put("createdAt", found.getCreatedAt() == null ? null : found.getCreatedAt().toString());
        out.put("acknowledgeHours", policy.get("acknowledgeHours"));
        out.put("remoteId", found.getRemoteId());
        out.put("lang", normalized);
        out.put("message", localizedStatusMessage(found.getStatus(), normalized));
        out.put("wave", STATUS_WAVE);
        out.put("cue", "Public CVD reporter status lite — redacted tracking view only; not ENISA filing");
        return out;
    }

    private static String localizedStatusMessage(String status, String lang) {
        String st = status == null ? "UNKNOWN" : status.toUpperCase(Locale.ROOT);
        return switch (lang) {
            case "de" -> switch (st) {
                case "OPEN" -> "Eingereicht — Triage ausstehend";
                case "TRIAGED" -> "Triagiert — in Bearbeitung";
                case "CLOSED" -> "Geschlossen";
                default -> "Status: " + st;
            };
            case "fr" -> switch (st) {
                case "OPEN" -> "Soumis — triage en attente";
                case "TRIAGED" -> "Trié — en cours de traitement";
                case "CLOSED" -> "Clôturé";
                default -> "Statut : " + st;
            };
            case "nl" -> switch (st) {
                case "OPEN" -> "Ingediend — triage in afwachting";
                case "TRIAGED" -> "Getriageerd — in behandeling";
                case "CLOSED" -> "Gesloten";
                default -> "Status: " + st;
            };
            default -> switch (st) {
                case "OPEN" -> "Submitted — triage pending";
                case "TRIAGED" -> "Triaged — in progress";
                case "CLOSED" -> "Closed";
                default -> "Status: " + st;
            };
        };
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listIntake(UUID tenantId, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CvdIntakeSubmissionEntity s : submissionsFor(tenantId)) {
            if (st != null && !st.equals(s.getStatus())) continue;
            items.add(submissionEntityView(s));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 144);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> syncIntake(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> seeds = seedSubmissions(forceSeed ? 3 : 0);
        List<Map<String, Object>> upserted = new ArrayList<>();

        if (!dryRun && forceSeed) {
            for (Map<String, Object> seed : seeds) {
                upserted.add(upsertSeed(tenantId, seed, actor));
            }
            recordRun(tenantId, "intake-forceSeed", false, upserted.size(), actor);
            auditService.record("CVD_INTAKE_SYNC", actor, "CvdIntakeSubmission", null,
                    "upserted=" + upserted.size(), tenantId);
        } else {
            for (Map<String, Object> seed : seeds) {
                upserted.add(seedPreview(seed));
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("upserted", upserted.size());
        out.put("items", upserted);
        out.put("cue", dryRun ? "Would seed " + upserted.size() + " lab intake submissions" : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> acceptSubmission(UUID id, UUID tenantId, String actor) {
        CvdIntakeSubmissionEntity entity = requireSubmission(id, tenantId);
        if ("SPAM".equals(entity.getStatus())) {
            throw new IllegalArgumentException("Cannot accept SPAM submission");
        }

        UUID caseId = entity.getCaseId();
        if (caseId == null) {
            caseId = openCvdCase(entity.getTitle(), entity.getDetail(), entity.getCve(),
                    entity.getSeverity(), entity.getProductRemoteId(), tenantId);
            entity.setCaseId(caseId);
        }

        entity.setStatus("ACCEPTED");
        submissionRepository.save(entity);

        auditService.record("CVD_INTAKE_ACCEPT", actor, "CvdIntakeSubmission", entity.getId().toString(),
                "caseId=" + caseId, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("accepted", true);
        out.put("submissionId", entity.getId().toString());
        out.put("caseId", caseId == null ? null : caseId.toString());
        out.put("submission", submissionEntityView(entity));
        out.put("cue", CUE);
        return out;
    }

    // --- helpers ---

    private UUID openCvdCase(String title, String description, String cve, String severity,
                               String productRemoteId, UUID tenantId) {
        Map<String, Object> caseBody = new LinkedHashMap<>();
        caseBody.put("title", title);
        caseBody.put("summary", description);
        caseBody.put("cve", cve);
        caseBody.put("severity", severity);
        caseBody.put("reporterChannel", "FORM");
        UUID productId = resolveProductId(productRemoteId, tenantId);
        if (productId != null) {
            caseBody.put("productId", productId.toString());
        }
        Map<String, Object> created = cvdDisclosureService.createCase(caseBody, tenantId, "public-reporter");
        if (created.get("case") instanceof Map<?, ?> c && c.get("id") != null) {
            return UUID.fromString(String.valueOf(c.get("id")));
        }
        return null;
    }

    private UUID resolveProductId(String productRemoteId, UUID tenantId) {
        if (productRemoteId == null || productRemoteId.isBlank() || productRepository == null) {
            return null;
        }
        return productRepository.findByTenantIdAndRemoteId(tenantId, productRemoteId)
                .or(() -> productRepository.findByRemoteId(productRemoteId))
                .map(CraProductEntity::getId)
                .orElse(null);
    }

    private Map<String, Object> upsertSeed(UUID tenantId, Map<String, Object> seed, String actor) {
        String remoteId = String.valueOf(seed.get("remoteId"));
        CvdIntakeSubmissionEntity e = (tenantId == null
                ? submissionRepository.findByRemoteId(remoteId)
                : submissionRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .or(() -> submissionRepository.findByRemoteId(remoteId))
                .orElseGet(CvdIntakeSubmissionEntity::new);

        boolean created = e.getId() == null;
        if (created) {
            e.setId(UUID.randomUUID());
            e.setRemoteId(remoteId);
            e.setCreatedAt(Instant.now());
        }
        e.setTenantId(tenantId);
        e.setReporterEmailHash(String.valueOf(seed.get("reporterEmailHash")));
        e.setReporterChannel("FORM");
        e.setTitle(String.valueOf(seed.get("title")));
        e.setCve(seed.get("cve") == null ? null : String.valueOf(seed.get("cve")));
        e.setSeverity(String.valueOf(seed.get("severity")));
        e.setProductRemoteId(seed.get("productRemoteId") == null
                ? null : String.valueOf(seed.get("productRemoteId")));
        e.setStatus(String.valueOf(seed.get("status")));
        e.setDetail(seed.get("detail") == null ? null : String.valueOf(seed.get("detail")));

        if (created && seed.get("openCase") != null
                && Boolean.parseBoolean(String.valueOf(seed.get("openCase")))) {
            UUID caseId = openCvdCase(e.getTitle(), e.getDetail(), e.getCve(), e.getSeverity(),
                    e.getProductRemoteId(), tenantId);
            e.setCaseId(caseId);
        }
        submissionRepository.save(e);
        return submissionEntityView(e);
    }

    private List<Map<String, Object>> seedSubmissions(int count) {
        if (count <= 0) return List.of();
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(seedEntry("intake-lab-xz-backdoor-001",
                "Lab form — OpenSSL xz backdoor report",
                "CVE-2024-3094", "CRITICAL", "vulnscan-server", "RECEIVED",
                "Seeded lab intake — reporter via public form", true));
        out.add(seedEntry("intake-lab-http2-reset-002",
                "Lab form — HTTP/2 Rapid Reset",
                "CVE-2023-44487", "HIGH", "edge-gateway-fw", "RECEIVED",
                "Seeded lab intake awaiting triage", true));
        out.add(seedEntry("intake-lab-libwebp-003",
                "Lab form — libwebp heap overflow",
                "CVE-2023-4863", "HIGH", "mobile-sdk", "ACCEPTED",
                "Seeded lab intake already accepted", false));
        return out.subList(0, Math.min(count, out.size()));
    }

    private Map<String, Object> seedEntry(String remoteId, String title, String cve,
                                           String severity, String productRemoteId, String status,
                                           String detail, boolean openCase) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("remoteId", remoteId);
        m.put("title", title);
        m.put("cve", cve);
        m.put("severity", severity);
        m.put("productRemoteId", productRemoteId);
        m.put("status", status);
        m.put("detail", detail);
        m.put("reporterEmailHash", hashReporterEmail("reporter+" + remoteId + "@example.invalid"));
        m.put("openCase", openCase);
        return m;
    }

    private Map<String, Object> seedPreview(Map<String, Object> seed) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("remoteId", seed.get("remoteId"));
        m.put("title", seed.get("title"));
        m.put("status", seed.get("status"));
        return m;
    }

    private CvdIntakeSubmissionEntity requireSubmission(UUID id, UUID tenantId) {
        CvdIntakeSubmissionEntity entity = submissionRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Submission not found"));
        if (tenantId != null && entity.getTenantId() != null && !tenantId.equals(entity.getTenantId())) {
            throw new IllegalArgumentException("Submission not found");
        }
        return entity;
    }

    private List<CvdIntakeSubmissionEntity> submissionsFor(UUID tenantId) {
        if (tenantId == null) return submissionRepository.findAllByOrderByCreatedAtDesc();
        List<CvdIntakeSubmissionEntity> t = submissionRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return submissionRepository.findAllByOrderByCreatedAtDesc();
    }

    private List<CraProductEntity> productsFor(UUID tenantId) {
        if (tenantId == null) return productRepository.findAllByOrderByNameAsc();
        List<CraProductEntity> t = productRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return productRepository.findAllByOrderByNameAsc();
    }

    private Map<String, Object> submissionEntityView(CvdIntakeSubmissionEntity s) {
        return submissionView(s.getId(), s.getRemoteId(), s.getTitle(), s.getCve(), s.getSeverity(),
                s.getProductRemoteId(), s.getStatus(), s.getCaseId(), s.getDetail(),
                s.getReporterEmailHash(), s.getCreatedAt());
    }

    private Map<String, Object> submissionView(UUID id, String remoteId, String title, String cve,
                                                String severity, String productRemoteId, String status,
                                                UUID caseId, String detail, String emailHash,
                                                Instant createdAt) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (id != null) m.put("id", id.toString());
        m.put("remoteId", remoteId);
        m.put("title", title);
        m.put("cve", cve);
        m.put("severity", severity);
        m.put("productRemoteId", productRemoteId);
        m.put("status", status);
        m.put("caseId", caseId == null ? null : caseId.toString());
        m.put("detail", detail);
        m.put("reporterChannel", "FORM");
        m.put("reporterEmailHash", redactHash(emailHash));
        m.put("createdAt", createdAt == null ? null : createdAt.toString());
        return m;
    }

    private String normalizeSeverity(Object raw) {
        if (raw == null || String.valueOf(raw).isBlank()) return "HIGH";
        String s = String.valueOf(raw).trim().toUpperCase(Locale.ROOT);
        return ALLOWED_SEVERITIES.contains(s) ? s : "HIGH";
    }

    static String generateTrackingToken() {
        byte[] bytes = new byte[16];
        TOKEN_RANDOM.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    static String hashToken(String token) {
        if (token == null || token.isBlank()) return null;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(token.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception e) {
            return null;
        }
    }

    private String encodeDetailWithTrackingHash(String description, String trackingTokenHash) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("body", description == null ? "" : description);
        detail.put("trackingTokenHash", trackingTokenHash);
        try {
            return mapper.writeValueAsString(detail);
        } catch (Exception e) {
            return "{\"body\":\"" + (description == null ? "" : description.replace("\"", "\\\""))
                    + "\",\"trackingTokenHash\":\"" + trackingTokenHash + "\"}";
        }
    }

    private String extractTrackingTokenHash(String detail) {
        if (detail == null || detail.isBlank()) return null;
        if (detail.trim().startsWith("{")) {
            try {
                @SuppressWarnings("unchecked")
                Map<String, Object> parsed = mapper.readValue(detail, Map.class);
                Object hash = parsed.get("trackingTokenHash");
                return hash == null ? null : String.valueOf(hash);
            } catch (Exception ignored) {
                return null;
            }
        }
        return null;
    }

    static String hashReporterEmail(String email) {
        if (email == null || email.isBlank()) return null;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(email.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }

    private static String redactHash(String hash) {
        if (hash == null || hash.length() < 12) return hash;
        return hash.substring(0, 8) + "…" + hash.substring(hash.length() - 4);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted, String actor) {
        CvdSyncRunEntity r = new CvdSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setEvaluated(0);
        r.setLinked(0);
        r.setDetail("intake submissions seeded");
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }
}
