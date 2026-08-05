package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.EuArticleControlEntity;
import com.vulnscan.core.entity.EuArticleEntity;
import com.vulnscan.core.entity.EuArticleTraceSyncRunEntity;
import com.vulnscan.core.entity.EuControlEvidenceBindingEntity;
import com.vulnscan.core.repository.EuArticleControlRepository;
import com.vulnscan.core.repository.EuArticleRepository;
import com.vulnscan.core.repository.EuArticleTraceSyncRunRepository;
import com.vulnscan.core.repository.EuControlEvidenceBindingRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.tenant.TenantAccessGuard;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 181/182/209 — EU article traceability registry + evidence-completeness engine lite.
 * Maps CRA/NIS2/DORA articles to controls to heuristic artifact-presence bindings,
 * and pins content hashes when evidence is PRESENT (Wave 209).
 * Not legal opinion / not notified-body certification / not ENISA filing.
 */
@Service
public class EuArticleTraceabilityService {

    public static final String CUE =
            "EU article traceability lite — not legal opinion / not notified-body certification";
    public static final int WAVE = 181;

    private final EuArticleRepository articleRepository;
    private final EuArticleControlRepository controlRepository;
    private final EuControlEvidenceBindingRepository bindingRepository;
    private final EuArticleTraceSyncRunRepository syncRunRepository;
    private final AuditService auditService;
    private final TenantAccessGuard tenantAccessGuard;
    private final ObjectProvider<CraPublicSbomService> sbomServiceProvider;
    private final ObjectProvider<CraDeclarationOfConformityService> docServiceProvider;
    private final ObjectProvider<CvdDisclosureService> cvdServiceProvider;
    private final ObjectProvider<Nis2AuthorityNotificationPackService> nis2PackServiceProvider;
    private final ObjectProvider<DoraRegisterOfInformationService> doraRoiServiceProvider;
    private final ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider;
    private final ObjectProvider<CraPublicPortalMetaService> publicPortalServiceProvider;
    private final ObjectProvider<Nis2Art21MeasuresService> art21MeasuresServiceProvider;

    public EuArticleTraceabilityService(EuArticleRepository articleRepository,
                                        EuArticleControlRepository controlRepository,
                                        EuControlEvidenceBindingRepository bindingRepository,
                                        EuArticleTraceSyncRunRepository syncRunRepository,
                                        AuditService auditService,
                                        TenantAccessGuard tenantAccessGuard,
                                        ObjectProvider<CraPublicSbomService> sbomServiceProvider,
                                        ObjectProvider<CraDeclarationOfConformityService> docServiceProvider,
                                        ObjectProvider<CvdDisclosureService> cvdServiceProvider,
                                        ObjectProvider<Nis2AuthorityNotificationPackService> nis2PackServiceProvider,
                                        ObjectProvider<DoraRegisterOfInformationService> doraRoiServiceProvider,
                                        ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider,
                                        ObjectProvider<CraPublicPortalMetaService> publicPortalServiceProvider,
                                        ObjectProvider<Nis2Art21MeasuresService> art21MeasuresServiceProvider) {
        this.articleRepository = articleRepository;
        this.controlRepository = controlRepository;
        this.bindingRepository = bindingRepository;
        this.syncRunRepository = syncRunRepository;
        this.auditService = auditService;
        this.tenantAccessGuard = tenantAccessGuard;
        this.sbomServiceProvider = sbomServiceProvider;
        this.docServiceProvider = docServiceProvider;
        this.cvdServiceProvider = cvdServiceProvider;
        this.nis2PackServiceProvider = nis2PackServiceProvider;
        this.doraRoiServiceProvider = doraRoiServiceProvider;
        this.capsuleServiceProvider = capsuleServiceProvider;
        this.publicPortalServiceProvider = publicPortalServiceProvider;
        this.art21MeasuresServiceProvider = art21MeasuresServiceProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, String framework, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String fw = framework == null || framework.isBlank() ? null : framework.trim().toUpperCase(Locale.ROOT);
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuArticleEntity a : articlesFor(tenantId)) {
            if (fw != null && !fw.equals(a.getFramework())) continue;
            if (st != null && !st.equals(a.getStatus())) continue;
            items.add(articleView(a, tenantId));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    /**
     * Wave 196 — fetch-by-id goes through {@link TenantAccessGuard}: a tenant asking for another
     * tenant's article is denied (403) rather than silently served.
     */
    @Transactional(readOnly = true)
    public Map<String, Object> get(UUID id, UUID tenantId) {
        EuArticleEntity a = articleRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("EU article not found"));
        tenantAccessGuard.assertSameTenant(tenantId, a.getTenantId());
        Map<String, Object> out = articleView(a, tenantId);
        out.put("tenantId", a.getTenantId() == null ? null : a.getTenantId().toString());
        out.put("wave", 196);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EuArticleEntity> articles = articlesFor(tenantId);
        Map<String, Integer> byFramework = new LinkedHashMap<>();
        int presentBindings = 0, gapBindings = 0, unsignedBindings = 0, expiredBindings = 0, totalBindings = 0;
        int hashedBindings = 0, unhashedPresent = 0;
        for (EuArticleEntity a : articles) {
            byFramework.merge(a.getFramework(), 1, Integer::sum);
            for (EuArticleControlEntity c : controlsFor(a.getId(), tenantId)) {
                for (EuControlEvidenceBindingEntity b : bindingsFor(c.getId(), tenantId)) {
                    totalBindings++;
                    switch (nullToEmpty(b.getStatus())) {
                        case "PRESENT" -> {
                            presentBindings++;
                            if (b.getEvidenceContentHash() != null && !b.getEvidenceContentHash().isBlank()) {
                                hashedBindings++;
                            } else {
                                unhashedPresent++;
                            }
                        }
                        case "UNSIGNED" -> unsignedBindings++;
                        case "EXPIRED" -> expiredBindings++;
                        default -> gapBindings++;
                    }
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("articles", articles.size());
        out.put("byFramework", byFramework);
        out.put("bindingsTotal", totalBindings);
        out.put("bindingsPresent", presentBindings);
        out.put("bindingsHashed", hashedBindings);
        out.put("bindingsUnhashedPresent", unhashedPresent);
        out.put("bindingsUnsigned", unsignedBindings);
        out.put("bindingsExpired", expiredBindings);
        out.put("bindingsGap", gapBindings);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<EuArticleEntity> articles = articlesFor(tenantId);
        List<Map<String, Object>> articleScores = new ArrayList<>();
        List<Map<String, Object>> gaps = new ArrayList<>();
        double sum = 0.0;

        for (EuArticleEntity a : articles) {
            Map<String, Object> scored = scoreArticle(a, tenantId);
            articleScores.add(scored);
            sum += num(scored, "scorePercent");
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> articleGaps = (List<Map<String, Object>>) scored.get("gaps");
            gaps.addAll(articleGaps);
        }

        double composite = articles.isEmpty() ? 0.0 : round(sum / articles.size());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", composite);
        out.put("articlesTotal", articles.size());
        out.put("articleScores", articleScores);
        out.put("gaps", gaps.subList(0, Math.min(30, gaps.size())));
        out.put("gapCount", gaps.size());
        Map<String, Object> bindingSummary = summary(tenantId);
        out.put("bindingsHashed", bindingSummary.get("bindingsHashed"));
        out.put("bindingsUnhashedPresent", bindingSummary.get("bindingsUnhashedPresent"));
        out.put("scoringFormula",
                "average(articleScorePercent); PRESENT+hash=1.0, PRESENT-nohash/UNSIGNED=0.5, EXPIRED/GAP=0 (Wave 209)");
        out.put("wave", 209);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(UUID tenantId) {
        Map<String, Object> readiness = readiness(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuArticleEntity a : articlesFor(tenantId)) {
            items.add(articleView(a, tenantId));
        }

        Map<String, Object> boardPack = new LinkedHashMap<>();
        boardPack.put("format", "EU_ARTICLE_TRACE_BOARD_PACK");
        boardPack.put("wave", WAVE);
        boardPack.put("generatedAt", Instant.now().toString());
        boardPack.put("tenantId", tenantId == null ? null : tenantId.toString());
        boardPack.put("scorePercent", readiness.get("scorePercent"));
        boardPack.put("articlesTotal", readiness.get("articlesTotal"));
        boardPack.put("articleScores", readiness.get("articleScores"));
        boardPack.put("articles", items);
        boardPack.put("gaps", readiness.get("gaps"));
        boardPack.put("gapCount", readiness.get("gapCount"));
        boardPack.put("cue", CUE);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "READY");
        out.put("export", boardPack);
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> templates = forceSeed ? articleTemplates() : List.of();

        int articlesSeeded = 0, controlsSeeded = 0, bindingsEvaluated = 0;
        if (!dryRun) {
            for (Map<String, Object> t : templates) {
                EuArticleEntity article = upsertArticle(tenantId, t);
                articlesSeeded++;
                @SuppressWarnings("unchecked")
                List<Map<String, Object>> controls = (List<Map<String, Object>>) t.get("controls");
                for (Map<String, Object> ct : controls) {
                    EuArticleControlEntity control = upsertControl(tenantId, article.getId(), ct);
                    controlsSeeded++;
                    upsertBinding(tenantId, control.getId(), String.valueOf(ct.get("artifactType")));
                    bindingsEvaluated++;
                }
            }
            // Re-evaluate bindings for all existing controls (heuristic presence may have changed)
            for (EuArticleEntity a : articlesFor(tenantId)) {
                for (EuArticleControlEntity c : controlsFor(a.getId(), tenantId)) {
                    for (EuControlEvidenceBindingEntity b : bindingsFor(c.getId(), tenantId)) {
                        upsertBinding(tenantId, c.getId(), b.getArtifactType());
                        bindingsEvaluated++;
                    }
                }
            }
            recordRun(tenantId, forceSeed ? "trace-forceSeed" : "trace-evaluate", false,
                    articlesSeeded, controlsSeeded, bindingsEvaluated,
                    "articles=" + articlesSeeded + " controls=" + controlsSeeded, actor);
            auditService.record("EU_ARTICLE_TRACE_SYNC", actor, "EuArticle", null,
                    "articles=" + articlesSeeded + " bindings=" + bindingsEvaluated, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", forceSeed ? "trace-forceSeed" : "trace-evaluate");
        out.put("articlesSeeded", dryRun ? 0 : articlesSeeded);
        out.put("controlsSeeded", dryRun ? 0 : controlsSeeded);
        out.put("bindingsEvaluated", dryRun ? 0 : bindingsEvaluated);
        out.put("wave", WAVE);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to seed/evaluate article traceability" : CUE);
        return out;
    }

    // --- scoring (Wave 182) ---

    private Map<String, Object> scoreArticle(EuArticleEntity a, UUID tenantId) {
        List<EuArticleControlEntity> controls = controlsFor(a.getId(), tenantId);
        double weightedPresent = 0.0;
        int totalBindings = 0;
        List<Map<String, Object>> gaps = new ArrayList<>();
        List<Map<String, Object>> controlViews = new ArrayList<>();

        for (EuArticleControlEntity c : controls) {
            List<Map<String, Object>> bindingViews = new ArrayList<>();
            for (EuControlEvidenceBindingEntity b : bindingsFor(c.getId(), tenantId)) {
                totalBindings++;
                boolean hashed = b.getEvidenceContentHash() != null && !b.getEvidenceContentHash().isBlank();
                double weight = switch (nullToEmpty(b.getStatus())) {
                    case "PRESENT" -> hashed ? 1.0 : 0.5;
                    case "UNSIGNED" -> 0.5;
                    default -> 0.0;
                };
                weightedPresent += weight;
                bindingViews.add(bindingView(b));
                if (weight < 1.0) {
                    Map<String, Object> gap = new LinkedHashMap<>();
                    gap.put("article", a.getCode());
                    gap.put("control", c.getControlCode());
                    gap.put("artifactType", b.getArtifactType());
                    gap.put("status", b.getStatus());
                    gap.put("hashed", hashed);
                    String msg = c.getTitle() + " — " + b.getArtifactType() + " evidence " + b.getStatus();
                    if ("PRESENT".equals(b.getStatus()) && !hashed) {
                        msg += " (missing content hash — Wave 209)";
                    }
                    gap.put("message", msg);
                    gaps.add(gap);
                }
            }
            Map<String, Object> cv = new LinkedHashMap<>();
            cv.put("id", c.getId().toString());
            cv.put("controlCode", c.getControlCode());
            cv.put("title", c.getTitle());
            cv.put("bindings", bindingViews);
            controlViews.add(cv);
        }

        double score = totalBindings == 0 ? 0.0 : round(100.0 * weightedPresent / totalBindings);
        String status = totalBindings == 0 ? "MISSING" : score >= 80.0 ? "READY" : score >= 50.0 ? "PARTIAL" : "GAP";

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("articleId", a.getId().toString());
        out.put("code", a.getCode());
        out.put("framework", a.getFramework());
        out.put("title", a.getTitle());
        out.put("articleRef", a.getArticleRef());
        out.put("version", a.getVersion());
        out.put("scorePercent", score);
        out.put("status", status);
        out.put("controls", controlViews);
        out.put("gaps", gaps);
        return out;
    }

    // --- evidence heuristics ---

    private void upsertBinding(UUID tenantId, UUID controlId, String artifactType) {
        EuControlEvidenceBindingEntity b = bindingRepository.findByControlIdAndArtifactType(controlId, artifactType)
                .orElseGet(EuControlEvidenceBindingEntity::new);
        Map<String, Object> presence = evaluatePresence(artifactType, tenantId);
        if (b.getId() == null) {
            b.setId(UUID.randomUUID());
            b.setCreatedAt(Instant.now());
        }
        b.setTenantId(tenantId);
        b.setControlId(controlId);
        b.setArtifactType(artifactType);
        b.setStatus(String.valueOf(presence.get("status")));
        b.setArtifactRef(presence.get("artifactRef") == null ? null : String.valueOf(presence.get("artifactRef")));
        b.setDetail(presence.get("detail") == null ? null : String.valueOf(presence.get("detail")));
        // Wave 209 — pin content hash for PRESENT evidence (capsule payloadHash preferred).
        if ("PRESENT".equals(b.getStatus())) {
            pinEvidenceHash(b, presence, tenantId);
        } else {
            b.setEvidenceContentHash(null);
            b.setCapsuleId(null);
            b.setHashedAt(null);
        }
        bindingRepository.save(b);
    }

    private void pinEvidenceHash(EuControlEvidenceBindingEntity b, Map<String, Object> presence, UUID tenantId) {
        String hash = null;
        UUID capsuleId = null;
        if ("CAPSULE".equals(b.getArtifactType())) {
            SignedEvidenceCapsuleService caps = capsuleServiceProvider.getIfAvailable();
            if (caps != null) {
                try {
                    Map<String, Object> list = caps.list(tenantId, null, "SEALED", 1);
                    Object items = list.get("items");
                    if (items instanceof List<?> l && !l.isEmpty() && l.get(0) instanceof Map<?, ?> row) {
                        if (row.get("payloadHash") != null) hash = String.valueOf(row.get("payloadHash"));
                        if (row.get("id") != null) {
                            try { capsuleId = UUID.fromString(String.valueOf(row.get("id"))); }
                            catch (Exception ignored) { }
                        }
                    }
                } catch (Exception ignored) { }
            }
        }
        if (hash == null || hash.isBlank()) {
            String canonical = b.getArtifactType() + "|"
                    + nullToEmpty(b.getArtifactRef()) + "|"
                    + nullToEmpty(b.getStatus()) + "|"
                    + nullToEmpty(b.getDetail()) + "|"
                    + String.valueOf(presence.getOrDefault("seedNonce", "v209"));
            hash = sha256Hex(canonical);
        }
        b.setEvidenceContentHash(hash);
        b.setCapsuleId(capsuleId);
        b.setHashedAt(Instant.now());
    }

    private Map<String, Object> evaluatePresence(String artifactType, UUID tenantId) {
        Map<String, Object> out = new LinkedHashMap<>();
        try {
            switch (artifactType) {
                case "SBOM" -> {
                    CraPublicSbomService svc = sbomServiceProvider.getIfAvailable();
                    if (svc == null) return gap(out, "CraPublicSbomService not available");
                    Map<String, Object> s = svc.summary(tenantId);
                    int published = intVal(s.get("published"));
                    if (published > 0) return present(out, "sbom:" + published + " published", "SBOM component evidence published");
                    return gap(out, "No published SBOM found — sync CRA public SBOM (Wave 143)");
                }
                case "DOC" -> {
                    CraDeclarationOfConformityService svc = docServiceProvider.getIfAvailable();
                    if (svc == null) return gap(out, "CraDeclarationOfConformityService not available");
                    Map<String, Object> s = svc.summary(tenantId);
                    int signed = intVal(s.get("signed"));
                    int docs = intVal(s.get("docs"));
                    int revoked = intVal(s.get("revoked"));
                    if (signed > 0) return present(out, "doc:" + signed + " signed", "Signed Declaration of Conformity on file");
                    if (revoked > 0 && signed == 0) return out(out, "EXPIRED", null, "DoC revoked with no signed replacement");
                    if (docs > 0) return out(out, "UNSIGNED", null, "DoC drafted but not yet signed (Wave 146)");
                    return gap(out, "No Declaration of Conformity — generate/sign CRA DoC (Wave 146)");
                }
                case "CVD" -> {
                    CvdDisclosureService svc = cvdServiceProvider.getIfAvailable();
                    if (svc == null) return gap(out, "CvdDisclosureService not available");
                    Map<String, Object> s = svc.summary(tenantId);
                    int total = intVal(s.get("open")) + intVal(s.get("disclosed")) + intVal(s.get("withdrawn"));
                    if (total > 0) return present(out, "cvd-cases:" + total, "CVD case-handling process evidenced");
                    return gap(out, "No CVD cases on file — sync CVD disclosure (Wave 133)");
                }
                case "NIS2_PACK" -> {
                    Nis2AuthorityNotificationPackService svc = nis2PackServiceProvider.getIfAvailable();
                    if (svc == null) return gap(out, "Nis2AuthorityNotificationPackService not available");
                    Map<String, Object> s = svc.summary(tenantId);
                    int ready = intVal(s.get("ready")) + intVal(s.get("exported")) + intVal(s.get("delivered"));
                    int draft = intVal(s.get("draft"));
                    if (ready > 0) return present(out, "nis2-pack:" + ready, "NIS2 authority notification pack ready/exported");
                    if (draft > 0) return out(out, "UNSIGNED", null, "NIS2 authority pack drafted but not READY (Wave 150)");
                    return gap(out, "No NIS2 authority notification pack — generate (Wave 150)");
                }
                case "DORA_ROI" -> {
                    DoraRegisterOfInformationService svc = doraRoiServiceProvider.getIfAvailable();
                    if (svc == null) return gap(out, "DoraRegisterOfInformationService not available");
                    Map<String, Object> s = svc.summary(tenantId);
                    int entries = intVal(s.get("entries"));
                    if (entries > 0) return present(out, "dora-roi:" + entries, "DORA Register of Information entry present");
                    return gap(out, "No DORA Register of Information entries — sync DORA ROI (Wave 134)");
                }
                case "CAPSULE" -> {
                    SignedEvidenceCapsuleService svc = capsuleServiceProvider.getIfAvailable();
                    if (svc == null) return gap(out, "SignedEvidenceCapsuleService not available");
                    Map<String, Object> s = svc.summary(tenantId);
                    int sealed = intVal(s.get("sealed"));
                    int total = intVal(s.get("total"));
                    if (sealed > 0) return present(out, "capsule:" + sealed, "Signed evidence capsule sealed (Wave 137)");
                    if (total > 0) return out(out, "UNSIGNED", null, "Evidence capsule drafted but not sealed (Wave 137)");
                    return gap(out, "No sealed evidence capsules — seal a capsule (Wave 137)");
                }
                case "PUBLIC_PORTAL" -> {
                    CraPublicPortalMetaService svc = publicPortalServiceProvider.getIfAvailable();
                    if (svc == null) return gap(out, "CraPublicPortalMetaService not available");
                    Map<String, Object> s = svc.summary(tenantId);
                    boolean enabled = Boolean.TRUE.equals(s.get("publicEnabled"));
                    if (enabled) return present(out, "portal:enabled", "CRA public manufacturer portal enabled (Wave 172)");
                    return gap(out, "CRA public portal not enabled — sync/enable public portal (Wave 172)");
                }
                case "NIS2_ART21_MEASURES" -> {
                    Nis2Art21MeasuresService svc = art21MeasuresServiceProvider.getIfAvailable();
                    if (svc == null) return gap(out, "Nis2Art21MeasuresService not available");
                    Map<String, Object> s = svc.readiness(tenantId);
                    double score = s.get("scorePercent") instanceof Number n ? n.doubleValue() : 0.0;
                    if (score >= 50.0) return present(out, "art21:" + score + "%", "NIS2 Art.21 measures library readiness (Wave 288)");
                    if (score > 0) return out(out, "UNSIGNED", null, "NIS2 Art.21 measures partially present (Wave 288)");
                    return gap(out, "No NIS2 Art.21 measures present — sync/evaluate measures library (Wave 288)");
                }
                default -> {
                    return gap(out, "Unknown artifact type " + artifactType);
                }
            }
        } catch (Exception ex) {
            return gap(out, "Presence check failed: " + ex.getMessage());
        }
    }

    private static Map<String, Object> present(Map<String, Object> out, String ref, String detail) {
        return out(out, "PRESENT", ref, detail);
    }

    private static Map<String, Object> gap(Map<String, Object> out, String detail) {
        return out(out, "GAP", null, detail);
    }

    private static Map<String, Object> out(Map<String, Object> out, String status, String ref, String detail) {
        out.put("status", status);
        out.put("artifactRef", ref);
        out.put("detail", detail);
        return out;
    }

    // --- seed templates ---

    private List<Map<String, Object>> articleTemplates() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(article("CRA-Art10", "CRA", "Vulnerability handling and reporting obligations", "Art.10", List.of(
                control("CRA-Art10-C1", "Actively exploited vulnerability disclosure coordination", "CVD"),
                control("CRA-Art10-C2", "Signed evidence capsule for vulnerability notification trail", "CAPSULE"))));
        out.add(article("CRA-Art13", "CRA", "Obligations of manufacturers", "Art.13", List.of(
                control("CRA-Art13-C1", "SBOM component provision", "SBOM"),
                control("CRA-Art13-C2", "Declaration of Conformity maintenance", "DOC"))));
        out.add(article("CRA-Art14", "CRA", "Reporting obligations of manufacturers", "Art.14", List.of(
                control("CRA-Art14-C1", "Coordinated vulnerability disclosure case handling", "CVD"),
                control("CRA-Art14-C2", "Public transparency portal publication", "PUBLIC_PORTAL"))));
        out.add(article("CRA-Art20", "CRA", "Conformity assessment procedures", "Art.20", List.of(
                control("CRA-Art20-C1", "SBOM evidence for conformity assessment", "SBOM"),
                control("CRA-Art20-C2", "Signed Declaration of Conformity", "DOC"))));
        out.add(article("NIS2-Art21", "NIS2", "Cybersecurity risk-management measures", "Art.21", List.of(
                control("NIS2-Art21-C1", "Risk analysis and incident handling measures", "NIS2_ART21_MEASURES"),
                control("NIS2-Art21-C2", "Vulnerability handling and cyber hygiene", "NIS2_ART21_MEASURES"))));
        out.add(article("NIS2-Art23", "NIS2", "Reporting obligations (incl. early-warning cue)", "Art.23", List.of(
                control("NIS2-Art23-C1", "Early-warning notification pack (24h cue)", "NIS2_PACK"),
                control("NIS2-Art23-C2", "Significant incident notification pack", "NIS2_PACK"))));
        out.add(article("DORA-Art28", "DORA", "ICT third-party risk management", "Art.28", List.of(
                control("DORA-Art28-C1", "Register of Information entry", "DORA_ROI"),
                control("DORA-Art28-C2", "ICT risk linkage evidence capsule", "CAPSULE"))));
        return out;
    }

    private Map<String, Object> article(String code, String framework, String title, String articleRef,
                                        List<Map<String, Object>> controls) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("code", code);
        m.put("framework", framework);
        m.put("title", title);
        m.put("articleRef", articleRef);
        m.put("controls", controls);
        return m;
    }

    private Map<String, Object> control(String code, String title, String artifactType) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("controlCode", code);
        m.put("title", title);
        m.put("artifactType", artifactType);
        return m;
    }

    // --- persistence helpers ---

    private EuArticleEntity upsertArticle(UUID tenantId, Map<String, Object> t) {
        String code = String.valueOf(t.get("code"));
        EuArticleEntity e = (tenantId == null
                ? articleRepository.findByCodeAndTenantIdIsNull(code)
                : articleRepository.findByTenantIdAndCode(tenantId, code))
                .orElseGet(EuArticleEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setCode(code);
        }
        e.setTenantId(tenantId);
        e.setFramework(String.valueOf(t.get("framework")));
        e.setTitle(String.valueOf(t.get("title")));
        e.setArticleRef(String.valueOf(t.get("articleRef")));
        if (e.getVersion() == null) e.setVersion("v1");
        e.setStatus("ACTIVE");
        e.setUpdatedAt(Instant.now());
        return articleRepository.save(e);
    }

    private EuArticleControlEntity upsertControl(UUID tenantId, UUID articleId, Map<String, Object> t) {
        String controlCode = String.valueOf(t.get("controlCode"));
        EuArticleControlEntity e = controlRepository.findByArticleIdAndControlCode(articleId, controlCode)
                .orElseGet(EuArticleControlEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setArticleId(articleId);
            e.setControlCode(controlCode);
        }
        e.setTenantId(tenantId);
        e.setTitle(String.valueOf(t.get("title")));
        return controlRepository.save(e);
    }

    // --- lookups ---

    /**
     * Wave 196 — a scoped caller only ever sees its own articles. Falling back to the global
     * catalogue here (as earlier waves did) leaked another tenant's traceability rows.
     */
    private List<EuArticleEntity> articlesFor(UUID tenantId) {
        if (tenantId == null) return articleRepository.findAllByOrderByCodeAsc();
        return articleRepository.findByTenantIdOrderByCodeAsc(tenantId);
    }

    private List<EuArticleControlEntity> controlsFor(UUID articleId, UUID tenantId) {
        return tenantAccessGuard.filter(
                controlRepository.findByArticleIdOrderByControlCodeAsc(articleId),
                EuArticleControlEntity::getTenantId, tenantId);
    }

    private List<EuControlEvidenceBindingEntity> bindingsFor(UUID controlId, UUID tenantId) {
        return tenantAccessGuard.filter(
                bindingRepository.findByControlIdOrderByCreatedAtDesc(controlId),
                EuControlEvidenceBindingEntity::getTenantId, tenantId);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<EuArticleTraceSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (EuArticleTraceSyncRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("articlesSeeded", r.getArticlesSeeded());
            m.put("controlsSeeded", r.getControlsSeeded());
            m.put("bindingsEvaluated", r.getBindingsEvaluated());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int articlesSeeded,
                           int controlsSeeded, int bindingsEvaluated, String detail, String actor) {
        EuArticleTraceSyncRunEntity run = new EuArticleTraceSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setArticlesSeeded(articlesSeeded);
        run.setControlsSeeded(controlsSeeded);
        run.setBindingsEvaluated(bindingsEvaluated);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    // --- views ---

    private Map<String, Object> articleView(EuArticleEntity a, UUID tenantId) {
        Map<String, Object> scored = scoreArticle(a, tenantId);
        Map<String, Object> m = new LinkedHashMap<>(scored);
        m.put("detail", a.getDetail());
        m.put("createdAt", a.getCreatedAt() == null ? null : a.getCreatedAt().toString());
        m.put("updatedAt", a.getUpdatedAt() == null ? null : a.getUpdatedAt().toString());
        return m;
    }

    private Map<String, Object> bindingView(EuControlEvidenceBindingEntity b) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", b.getId().toString());
        m.put("artifactType", b.getArtifactType());
        m.put("artifactRef", b.getArtifactRef());
        m.put("status", b.getStatus());
        m.put("detail", b.getDetail());
        m.put("evidenceContentHash", b.getEvidenceContentHash());
        m.put("capsuleId", b.getCapsuleId() == null ? null : b.getCapsuleId().toString());
        m.put("hashedAt", b.getHashedAt() == null ? null : b.getHashedAt().toString());
        m.put("hashed", b.getEvidenceContentHash() != null && !b.getEvidenceContentHash().isBlank());
        m.put("createdAt", b.getCreatedAt() == null ? null : b.getCreatedAt().toString());
        return m;
    }

    private static String sha256Hex(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] dig = md.digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(dig.length * 2);
            for (byte b : dig) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            return Integer.toHexString(s.hashCode());
        }
    }

    // --- helpers ---

    private static double round(double v) {
        return Math.round(v * 10.0) / 10.0;
    }

    private static int intVal(Object v) {
        if (v instanceof Number n) return n.intValue();
        if (v == null) return 0;
        try {
            return Integer.parseInt(String.valueOf(v));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static double num(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (v instanceof Number n) return n.doubleValue();
        if (v == null) return 0.0;
        try {
            return Double.parseDouble(String.valueOf(v));
        } catch (NumberFormatException e) {
            return 0.0;
        }
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
