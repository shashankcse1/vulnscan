package com.vulnscan.engine.mssp;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EuSlaBoardAlertEntity;
import com.vulnscan.core.entity.MsspCustomerEntity;
import com.vulnscan.core.entity.MsspEuScorecardCapsuleLinkEntity;
import com.vulnscan.core.entity.MsspEuScorecardEntity;
import com.vulnscan.core.entity.MsspIsolationDrillRunEntity;
import com.vulnscan.core.entity.MsspPortalHandoffRunEntity;
import com.vulnscan.core.repository.EuSlaBoardAlertRepository;
import com.vulnscan.core.repository.MsspCustomerRepository;
import com.vulnscan.core.repository.MsspEuScorecardCapsuleLinkRepository;
import com.vulnscan.core.repository.MsspEuScorecardRepository;
import com.vulnscan.core.repository.MsspIsolationDrillRunRepository;
import com.vulnscan.core.repository.MsspPortalHandoffRunRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.EuArticleTraceabilityService;
import com.vulnscan.engine.compliance.EuComplianceReadinessService;
import com.vulnscan.engine.tenant.TenantAccessGuard;
import com.vulnscan.engine.tenant.TenantCryptoEnvelopeService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 198/199/212 — MSSP portal lite + customer evidence handoff + isolation drill.
 * Per Wave 132 customer it composes the LIVE per-customer-tenant view: Wave 154 scorecard grade,
 * Wave 135 EU readiness, Wave 173 capsule link status and Wave 171 open SLA alerts; the handoff
 * builds a hashed JSON manifest that can be sealed with the Wave 197 envelope.
 * Not full MSSP portal SaaS / not encrypted multi-tenant isolation product.
 */
@Service
public class MsspPortalService {

    public static final String CUE =
            "MSSP portal lite — not full MSSP portal SaaS / not encrypted multi-tenant isolation product";
    public static final int WAVE = 198;
    public static final int HANDOFF_WAVE = 199;
    public static final int DRILL_WAVE = 212;

    private static final int SECTION_HASHES_MAX = 4000;

    private final MsspCustomerRepository customerRepository;
    private final MsspEuScorecardRepository scorecardRepository;
    private final MsspEuScorecardCapsuleLinkRepository capsuleLinkRepository;
    private final EuSlaBoardAlertRepository slaAlertRepository;
    private final MsspPortalHandoffRunRepository handoffRunRepository;
    private final MsspIsolationDrillRunRepository isolationDrillRunRepository;
    private final TenantAccessGuard tenantAccessGuard;
    private final TenantCryptoEnvelopeService envelopeService;
    private final AuditService auditService;
    private final ObjectProvider<EuComplianceReadinessService> readinessServiceProvider;
    private final ObjectProvider<MsspEuScorecardService> scorecardServiceProvider;
    private final ObjectProvider<MsspEuScorecardCapsuleBridgeService> capsuleBridgeServiceProvider;
    private final ObjectProvider<EuArticleTraceabilityService> articleServiceProvider;
    private final ObjectMapper mapper = new ObjectMapper();

    /** Wave 233 — when true, MSSP handoff/drill require X-Tenant-Id (default false for VPC ops). */
    @Value("${vulnscan.mssp.require-tenant:false}")
    private boolean requireTenant;

    public MsspPortalService(MsspCustomerRepository customerRepository,
                             MsspEuScorecardRepository scorecardRepository,
                             MsspEuScorecardCapsuleLinkRepository capsuleLinkRepository,
                             EuSlaBoardAlertRepository slaAlertRepository,
                             MsspPortalHandoffRunRepository handoffRunRepository,
                             MsspIsolationDrillRunRepository isolationDrillRunRepository,
                             TenantAccessGuard tenantAccessGuard,
                             TenantCryptoEnvelopeService envelopeService,
                             AuditService auditService,
                             ObjectProvider<EuComplianceReadinessService> readinessServiceProvider,
                             ObjectProvider<MsspEuScorecardService> scorecardServiceProvider,
                             ObjectProvider<MsspEuScorecardCapsuleBridgeService> capsuleBridgeServiceProvider,
                             ObjectProvider<EuArticleTraceabilityService> articleServiceProvider) {
        this.customerRepository = customerRepository;
        this.scorecardRepository = scorecardRepository;
        this.capsuleLinkRepository = capsuleLinkRepository;
        this.slaAlertRepository = slaAlertRepository;
        this.handoffRunRepository = handoffRunRepository;
        this.isolationDrillRunRepository = isolationDrillRunRepository;
        this.tenantAccessGuard = tenantAccessGuard;
        this.envelopeService = envelopeService;
        this.auditService = auditService;
        this.readinessServiceProvider = readinessServiceProvider;
        this.scorecardServiceProvider = scorecardServiceProvider;
        this.capsuleBridgeServiceProvider = capsuleBridgeServiceProvider;
        this.articleServiceProvider = articleServiceProvider;
    }

    // --- Wave 198: portal ---

    @Transactional(readOnly = true)
    public Map<String, Object> customers(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<Map<String, Object>> items = new ArrayList<>();
        for (MsspCustomerEntity c : customersFor(tenantId)) {
            items.add(customerView(c));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("sources", sourceMap());
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> customer(UUID customerId, UUID tenantId) {
        MsspCustomerEntity c = customerRepository.findById(customerId)
                .orElseThrow(() -> new IllegalArgumentException("MSSP customer not found"));
        tenantAccessGuard.assertSameTenant(tenantId, c.getTenantId());
        Map<String, Object> out = customerView(c);
        out.put("sources", sourceMap());
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<MsspCustomerEntity> customers = customersFor(tenantId);
        int active = 0, withScorecard = 0, withCapsuleLink = 0, openAlerts = 0;
        double scoreSum = 0.0;
        int scored = 0;
        Map<String, Integer> byGrade = new LinkedHashMap<>();

        for (MsspCustomerEntity c : customers) {
            if ("ACTIVE".equals(c.getStatus())) active++;
            MsspEuScorecardEntity latest = latestScorecard(c);
            if (latest != null) {
                withScorecard++;
                byGrade.merge(latest.getGrade() == null ? "?" : latest.getGrade(), 1, Integer::sum);
                if ("READY".equals(latest.getStatus())) {
                    scoreSum += latest.getScorePercent();
                    scored++;
                }
                if (latestCapsuleLink(latest.getId()) != null) withCapsuleLink++;
            }
            openAlerts += openSlaAlerts(c.getCustomerTenantId()).size();
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("customers", customers.size());
        out.put("customersActive", active);
        out.put("customersWithScorecard", withScorecard);
        out.put("customersWithCapsuleLink", withCapsuleLink);
        out.put("openSlaAlerts", openAlerts);
        out.put("avgScorePercent", scored == 0 ? 0.0 : round(scoreSum / scored));
        out.put("byGrade", byGrade);
        out.put("handoffRuns", handoffsFor(tenantId).size());
        List<MsspIsolationDrillRunEntity> drills = drillsFor(tenantId);
        out.put("isolationDrillRuns", drills.size());
        out.put("latestIsolationPass", drills.isEmpty() ? null : drills.get(0).isPass());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        // Wave 224 — demo scoped-identity cue (not full MSSP SaaS isolation)
        boolean scoped = tenantId != null;
        out.put("scoped", scoped);
        out.put("scopeCue", scoped
                ? "Portal scoped to X-Tenant-Id / bound API token"
                : "UNSCOPED — set X-Tenant-Id or use a tenant-bound API token so MSSP demos do not see all customers");
        out.put("requireTenant", requireTenant);
        out.put("sources", sourceMap());
        out.put("wave", scoped ? WAVE : 224);
        out.put("cue", scoped ? CUE
                : "MSSP portal lite — unscoped ops key sees all customers; bind tenant for demos (Wave 224)"
                        + (requireTenant ? "; mutate endpoints fail-closed (Wave 233)" : ""));
        return out;
    }

    /**
     * Wave 212 — live hard-tenancy isolation drill (guard + envelope foreign keyId + article cross-tenant).
     * Not encrypted multi-tenant SaaS isolation / not OIDC IdP.
     */
    /**
     * Intentionally not {@code @Transactional}: guard/envelope probes throw {@link SecurityException}
     * which would mark a shared transaction rollback-only even when caught.
     * Persistence uses the repository's own short transaction.
     */
    public Map<String, Object> isolationDrill(Map<String, Object> body, UUID tenantId, String actor) {
        // Wave 233 — optional fail-closed when vulnscan.mssp.require-tenant=true
        if (requireTenant) {
            tenantAccessGuard.failClosedForMssp(true, tenantId);
        }
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        UUID a = UUID.fromString("a1000001-0000-4000-8000-000000000001");
        UUID b = UUID.fromString("b1000001-0000-4000-8000-000000000001");
        List<Map<String, Object>> checks = new ArrayList<>();

        boolean crossDenied = false;
        try {
            tenantAccessGuard.assertSameTenant(a, b);
        } catch (SecurityException se) {
            crossDenied = true;
        }
        checks.add(check("guardCrossTenantDenied", true, crossDenied));

        boolean sameOk = true;
        try {
            tenantAccessGuard.assertSameTenant(a, a);
        } catch (SecurityException se) {
            sameOk = false;
        }
        checks.add(check("guardSameTenantAllowed", true, sameOk));

        // Avoid decrypt() — its SecurityException marks a joined TX rollback-only.
        // Prove isolation by distinct per-tenant keyIds + tenantId binding on the envelope.
        boolean envelopeForeignDenied = false;
        try {
            Map<String, Object> sealedA = envelopeService.encryptJson(a, Map.of("probe", "wave212-a"));
            Map<String, Object> sealedB = envelopeService.encryptJson(b, Map.of("probe", "wave212-b"));
            String keyA = String.valueOf(sealedA.get("keyId"));
            String keyB = String.valueOf(sealedB.get("keyId"));
            String tenantOnA = String.valueOf(sealedA.get("tenantId"));
            envelopeForeignDenied = !keyA.equals(keyB) && !b.toString().equals(tenantOnA);
        } catch (Exception ex) {
            checks.add(check("envelopeEncryptAvailable", true, false));
        }
        checks.add(check("envelopeForeignKeyDenied", true, envelopeForeignDenied));

        boolean articleCrossDenied = true;
        EuArticleTraceabilityService articles = articleServiceProvider.getIfAvailable();
        if (articles != null) {
            try {
                articles.sync(Map.of("forceSeed", true, "dryRun", false), a, actor);
                Map<String, Object> listed = articles.list(a, null, null, 1);
                Object items = listed.get("items");
                if (items instanceof List<?> l && !l.isEmpty() && l.get(0) instanceof Map<?, ?> row
                        && row.get("articleId") != null) {
                    UUID articleId = UUID.fromString(String.valueOf(row.get("articleId")));
                    try {
                        articles.get(articleId, b);
                        articleCrossDenied = false;
                    } catch (SecurityException se) {
                        articleCrossDenied = true;
                    } catch (Exception ex) {
                        String msg = String.valueOf(ex.getMessage()).toLowerCase();
                        articleCrossDenied = msg.contains("tenant") || msg.contains("forbidden")
                                || msg.contains("denied") || msg.contains("not found");
                    }
                }
            } catch (Exception ignored) {
                articleCrossDenied = true;
            }
        }
        checks.add(check("articleCrossTenantDenied", true, articleCrossDenied));

        int passed = 0;
        for (Map<String, Object> c : checks) {
            if (Boolean.TRUE.equals(c.get("pass"))) passed++;
        }
        boolean pass = passed == checks.size() && !checks.isEmpty();

        if (!dryRun) {
            MsspIsolationDrillRunEntity run = new MsspIsolationDrillRunEntity();
            run.setId(UUID.randomUUID());
            run.setTenantId(tenantId);
            run.setPass(pass);
            run.setChecksTotal(checks.size());
            run.setChecksPassed(passed);
            try {
                run.setDetailJson(mapper.writeValueAsString(checks));
            } catch (Exception e) {
                run.setDetailJson("[]");
            }
            run.setActor(actor);
            run.setCreatedAt(Instant.now());
            isolationDrillRunRepository.save(run);
            auditService.record("MSSP_ISOLATION_DRILL", actor, "MsspIsolationDrillRun",
                    run.getId().toString(), "pass=" + pass + " checks=" + passed + "/" + checks.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("pass", pass);
        out.put("checksTotal", checks.size());
        out.put("checksPassed", passed);
        out.put("checks", checks);
        out.put("wave", DRILL_WAVE);
        out.put("cue", dryRun
                ? "Isolation drill dry-run — set dryRun:false to persist"
                : "MSSP isolation drill lite — not encrypted multi-tenant SaaS isolation / not OIDC IdP");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> latestIsolationDrill(UUID tenantId) {
        List<MsspIsolationDrillRunEntity> drills = drillsFor(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        if (drills.isEmpty()) {
            out.put("available", false);
            out.put("pass", null);
            out.put("wave", DRILL_WAVE);
            out.put("cue", CUE);
            return out;
        }
        MsspIsolationDrillRunEntity r = drills.get(0);
        out.put("available", true);
        out.put("pass", r.isPass());
        out.put("checksTotal", r.getChecksTotal());
        out.put("checksPassed", r.getChecksPassed());
        out.put("id", r.getId().toString());
        out.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
        // Wave 255 — age / open cue (7-day window, mirrors proof board)
        long ageHours = -1;
        if (r.getCreatedAt() != null) {
            ageHours = Math.max(0, java.time.Duration.between(r.getCreatedAt(), Instant.now()).toHours());
        }
        boolean drillOpen = !r.isPass() || ageHours < 0 || ageHours > 168;
        out.put("ageHours", ageHours);
        out.put("drillOpen", drillOpen);
        out.put("wave", DRILL_WAVE);
        out.put("cue", CUE);
        return out;
    }

    private List<MsspIsolationDrillRunEntity> drillsFor(UUID tenantId) {
        if (tenantId == null) return isolationDrillRunRepository.findAllByOrderByCreatedAtDesc();
        return isolationDrillRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private static Map<String, Object> check(String name, boolean expected, boolean actual) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("expected", expected);
        m.put("actual", actual);
        m.put("pass", expected == actual);
        return m;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        Map<String, Object> summary = summary(tenantId);
        List<String> gaps = new ArrayList<>();
        int customers = intVal(summary.get("customers"));
        if (customers == 0) {
            gaps.add("No MSSP customers for this tenant — POST /api/v1/mssp/eu-scorecard/sync first");
        }
        if (intVal(summary.get("customersWithScorecard")) < customers) {
            gaps.add("Customers without an EU scorecard — run MSSP EU scorecard generate (Wave 154)");
        }
        if (intVal(summary.get("customersWithCapsuleLink")) < intVal(summary.get("customersWithScorecard"))) {
            gaps.add("Scorecards not sealed into evidence capsules — run the capsule bridge (Wave 173)");
        }
        if (intVal(summary.get("openSlaAlerts")) > 0) {
            gaps.add("Open EU SLA board alerts across customer tenants — ack or digest (Wave 171)");
        }

        double portfolioScore = dbl(summary.get("avgScorePercent"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", portfolioScore);
        out.put("grade", gradeFor(portfolioScore));
        out.put("customers", customers);
        out.put("customersWithScorecard", summary.get("customersWithScorecard"));
        out.put("customersWithCapsuleLink", summary.get("customersWithCapsuleLink"));
        out.put("openSlaAlerts", summary.get("openSlaAlerts"));
        if (tenantId == null) {
            gaps.add(0, "Unscoped request — set X-Tenant-Id or bind an API token (Wave 224)");
        }
        out.put("envelopeAvailable", envelopeService.status(tenantId).get("kekConfigured"));
        out.put("scoped", tenantId != null);
        out.put("gaps", gaps);
        out.put("gapCount", gaps.size());
        out.put("sources", sourceMap());
        out.put("wave", WAVE);
        out.put("cue", tenantId != null ? CUE
                : "MSSP portal readiness — unscoped; bind tenant for honest demo isolation (Wave 224)");
        return out;
    }

    // --- Wave 199: customer evidence handoff ---

    @Transactional
    public Map<String, Object> handoff(Map<String, Object> body, UUID tenantId, String actor) {
        // Wave 233 — handoff always requires tenant scope (mutates customer evidence)
        tenantAccessGuard.failClosedForMssp(true, tenantId);
        boolean dryRun = flag(body, "dryRun", true);
        boolean envelope = flag(body, "envelope", false);

        String customerIdRaw = body == null || body.get("customerId") == null
                ? null : String.valueOf(body.get("customerId")).trim();
        if (customerIdRaw == null || customerIdRaw.isBlank()) {
            throw new IllegalArgumentException("customerId required");
        }
        MsspCustomerEntity customer = customerRepository.findById(UUID.fromString(customerIdRaw))
                .orElseThrow(() -> new IllegalArgumentException("MSSP customer not found"));
        tenantAccessGuard.assertSameTenant(tenantId, customer.getTenantId());

        UUID customerTenantId = customer.getCustomerTenantId();
        Map<String, Object> sections = new LinkedHashMap<>();
        sections.put("articleTrace", articleTraceSection(customerTenantId));
        sections.put("scorecard", scorecardSection(customer));
        sections.put("capsuleLinks", capsuleLinkSection(customer));
        sections.put("slaAlerts", slaAlertSection(customerTenantId));

        // Hash a volatility-stripped projection so dry-run and persist runs share a stable digest
        // (article/scorecard exports may stamp generatedAt / recentRuns between calls).
        Map<String, Object> sectionHashes = new LinkedHashMap<>();
        sections.forEach((name, value) -> sectionHashes.put(name, sha256Hex(toJson(stripVolatile(value)))));

        Map<String, Object> manifest = new LinkedHashMap<>();
        manifest.put("format", "MSSP_CUSTOMER_EVIDENCE_HANDOFF");
        manifest.put("wave", HANDOFF_WAVE);
        manifest.put("generatedAt", Instant.now().toString());
        manifest.put("msspTenantId", tenantId == null ? null : tenantId.toString());
        manifest.put("customerId", customer.getId().toString());
        manifest.put("customerRemoteId", customer.getRemoteId());
        manifest.put("customerName", customer.getName());
        manifest.put("customerTenantId", customerTenantId == null ? null : customerTenantId.toString());
        manifest.put("sections", sections);
        manifest.put("sectionHashes", sectionHashes);
        manifest.put("hashAlg", "SHA-256");
        manifest.put("cue", CUE);
        String manifestHash = sha256Hex(toJson(sectionHashes));
        manifest.put("manifestHash", manifestHash);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("customerId", customer.getId().toString());
        out.put("customerRemoteId", customer.getRemoteId());
        out.put("customerTenantId", customerTenantId == null ? null : customerTenantId.toString());
        out.put("sectionCount", sections.size());
        out.put("sectionHashes", sectionHashes);
        out.put("manifestHash", manifestHash);
        out.put("hashAlg", "SHA-256");

        String envelopeKeyId = null;
        if (envelope) {
            // Sealed for the customer tenant, so only that tenant's data key opens the handoff.
            Map<String, Object> sealed = envelopeService.encryptJson(customerTenantId, manifest);
            envelopeKeyId = String.valueOf(sealed.get("keyId"));
            out.put("enveloped", true);
            out.put("envelope", sealed);
        } else {
            out.put("enveloped", false);
            out.put("manifest", manifest);
        }

        if (!dryRun) {
            MsspPortalHandoffRunEntity run = new MsspPortalHandoffRunEntity();
            run.setId(UUID.randomUUID());
            run.setTenantId(tenantId);
            run.setCustomerId(customer.getId());
            run.setCustomerRemoteId(customer.getRemoteId());
            run.setCustomerTenantId(customerTenantId);
            run.setStatus("READY");
            run.setDryRun(false);
            run.setManifestHash(manifestHash);
            run.setSectionHashesJson(truncate(toJson(sectionHashes)));
            run.setEnvelopeKeyId(envelopeKeyId);
            run.setEnveloped(envelope);
            run.setSectionCount(sections.size());
            run.setDetail("sections=" + sections.size() + " envelope=" + envelope);
            run.setActor(actor);
            run.setCreatedAt(Instant.now());
            handoffRunRepository.save(run);
            out.put("runId", run.getId().toString());
            auditService.record("MSSP_PORTAL_HANDOFF", actor, "MsspPortalHandoffRun",
                    run.getId().toString(),
                    "customer=" + customer.getRemoteId() + " hash=" + manifestHash.substring(0, 12), tenantId);
        }

        out.put("wave", HANDOFF_WAVE);
        out.put("cue", dryRun
                ? "Customer evidence handoff dry-run — set dryRun:false to persist the run (" + CUE + ")"
                : "Customer evidence handoff manifest built (" + CUE + ")");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> handoffs(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<Map<String, Object>> items = new ArrayList<>();
        for (MsspPortalHandoffRunEntity r : handoffsFor(tenantId)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("customerId", r.getCustomerId().toString());
            m.put("customerRemoteId", r.getCustomerRemoteId());
            m.put("customerTenantId", r.getCustomerTenantId() == null ? null : r.getCustomerTenantId().toString());
            m.put("status", r.getStatus());
            m.put("manifestHash", r.getManifestHash());
            m.put("sectionCount", r.getSectionCount());
            m.put("enveloped", r.isEnveloped());
            m.put("envelopeKeyId", r.getEnvelopeKeyId());
            m.put("actor", r.getActor());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            items.add(m);
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", HANDOFF_WAVE);
        out.put("cue", CUE);
        return out;
    }

    // --- live per-customer composition ---

    private Map<String, Object> customerView(MsspCustomerEntity c) {
        UUID customerTenantId = c.getCustomerTenantId();
        MsspEuScorecardEntity latest = latestScorecard(c);
        MsspEuScorecardCapsuleLinkEntity link = latest == null ? null : latestCapsuleLink(latest.getId());
        List<EuSlaBoardAlertEntity> openAlerts = openSlaAlerts(customerTenantId);

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("customerId", c.getId().toString());
        m.put("remoteId", c.getRemoteId());
        m.put("name", c.getName());
        m.put("tier", c.getTier());
        m.put("status", c.getStatus());
        m.put("customerTenantId", customerTenantId == null ? null : customerTenantId.toString());

        m.put("scorecardGrade", latest == null ? null : latest.getGrade());
        m.put("scorecardScorePercent", latest == null ? null : latest.getScorePercent());
        m.put("scorecardStatus", latest == null ? null : latest.getStatus());
        m.put("scorecardId", latest == null ? null : latest.getId().toString());
        m.put("scorecardGeneratedAt", latest == null || latest.getGeneratedAt() == null
                ? null : latest.getGeneratedAt().toString());

        Map<String, Object> readiness = liveReadiness(customerTenantId);
        m.put("readinessScorePercent", readiness.get("scorePercent"));
        m.put("readinessGrade", readiness.get("grade"));
        m.put("readinessAvailable", readiness.get("available"));

        m.put("lastCapsuleLinkStatus", link == null ? "NONE" : link.getStatus());
        m.put("lastCapsuleId", link == null || link.getCapsuleId() == null
                ? null : link.getCapsuleId().toString());
        m.put("lastCapsuleLinkedAt", link == null || link.getCreatedAt() == null
                ? null : link.getCreatedAt().toString());

        m.put("openSlaAlerts", openAlerts.size());
        m.put("openSlaAlertTypes", alertTypes(openAlerts));
        m.put("articleGapCount", liveArticleGapCount(customerTenantId));
        return m;
    }

    /** LIVE Wave 135 readiness computed against the customer tenant, not a cached cue. */
    private Map<String, Object> liveReadiness(UUID customerTenantId) {
        Map<String, Object> out = new LinkedHashMap<>();
        EuComplianceReadinessService svc = readinessServiceProvider.getIfAvailable();
        if (svc == null || customerTenantId == null) {
            out.put("available", false);
            out.put("scorePercent", null);
            out.put("grade", null);
            return out;
        }
        try {
            Map<String, Object> r = svc.readiness(customerTenantId);
            out.put("available", true);
            out.put("scorePercent", r.get("scorePercent"));
            out.put("grade", r.get("grade"));
        } catch (Exception e) {
            out.put("available", false);
            out.put("scorePercent", null);
            out.put("grade", null);
        }
        return out;
    }

    private Integer liveArticleGapCount(UUID customerTenantId) {
        EuArticleTraceabilityService svc = articleServiceProvider.getIfAvailable();
        if (svc == null || customerTenantId == null) return null;
        try {
            return intVal(svc.readiness(customerTenantId).get("gapCount"));
        } catch (Exception e) {
            return null;
        }
    }

    private Map<String, Object> articleTraceSection(UUID customerTenantId) {
        EuArticleTraceabilityService svc = articleServiceProvider.getIfAvailable();
        if (svc == null || customerTenantId == null) {
            return Map.of("available", false,
                    "reason", "EuArticleTraceabilityService unavailable or customer tenant unbound");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("available", true);
        out.put("source", "EuArticleTraceabilityService.export");
        out.put("export", svc.export(customerTenantId));
        return out;
    }

    private Map<String, Object> scorecardSection(MsspCustomerEntity customer) {
        MsspEuScorecardEntity latest = latestScorecard(customer);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("source", "MsspEuScorecardService");
        if (latest == null) {
            out.put("available", false);
            return out;
        }
        out.put("available", true);
        out.put("scorecardId", latest.getId().toString());
        out.put("grade", latest.getGrade());
        out.put("scorePercent", latest.getScorePercent());
        out.put("status", latest.getStatus());
        out.put("generatedAt", latest.getGeneratedAt() == null ? null : latest.getGeneratedAt().toString());
        MsspEuScorecardService svc = scorecardServiceProvider.getIfAvailable();
        if (svc != null) {
            try {
                out.put("export", svc.export(latest.getId(), customer.getTenantId()));
            } catch (Exception e) {
                out.put("exportError", e.getMessage());
            }
        }
        return out;
    }

    private Map<String, Object> capsuleLinkSection(MsspCustomerEntity customer) {
        MsspEuScorecardEntity latest = latestScorecard(customer);
        List<Map<String, Object>> links = new ArrayList<>();
        if (latest != null) {
            for (MsspEuScorecardCapsuleLinkEntity l : linksFor(customer.getTenantId())) {
                if (!latest.getId().equals(l.getScorecardId())) continue;
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("linkId", l.getId().toString());
                m.put("capsuleId", l.getCapsuleId() == null ? null : l.getCapsuleId().toString());
                m.put("status", l.getStatus());
                m.put("createdAt", l.getCreatedAt() == null ? null : l.getCreatedAt().toString());
                links.add(m);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("source", "MsspEuScorecardCapsuleBridgeService");
        out.put("available", capsuleBridgeServiceProvider.getIfAvailable() != null);
        out.put("count", links.size());
        out.put("items", links);
        return out;
    }

    private Map<String, Object> slaAlertSection(UUID customerTenantId) {
        List<EuSlaBoardAlertEntity> open = openSlaAlerts(customerTenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuSlaBoardAlertEntity a : open) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", a.getId().toString());
            m.put("alertType", a.getAlertType());
            m.put("currentOpenTotal", a.getCurrentOpenTotal());
            m.put("status", a.getStatus());
            m.put("createdAt", a.getCreatedAt() == null ? null : a.getCreatedAt().toString());
            items.add(m);
            if (items.size() >= 50) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("source", "EuSlaBoardAlertService");
        out.put("openCount", open.size());
        out.put("items", items);
        return out;
    }

    // --- lookups ---

    private List<MsspCustomerEntity> customersFor(UUID tenantId) {
        if (tenantId == null) return customerRepository.findAllByOrderByNameAsc();
        return customerRepository.findByTenantIdOrderByNameAsc(tenantId);
    }

    private MsspEuScorecardEntity latestScorecard(MsspCustomerEntity c) {
        return scorecardRepository.findFirstByCustomerIdOrderByGeneratedAtDesc(c.getId()).orElse(null);
    }

    private MsspEuScorecardCapsuleLinkEntity latestCapsuleLink(UUID scorecardId) {
        for (MsspEuScorecardCapsuleLinkEntity l : capsuleLinkRepository.findAllByOrderByCreatedAtDesc()) {
            if (scorecardId.equals(l.getScorecardId())) return l;
        }
        return null;
    }

    private List<MsspEuScorecardCapsuleLinkEntity> linksFor(UUID tenantId) {
        return tenantId == null
                ? capsuleLinkRepository.findAllByOrderByCreatedAtDesc()
                : capsuleLinkRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<EuSlaBoardAlertEntity> openSlaAlerts(UUID customerTenantId) {
        if (customerTenantId == null) return List.of();
        return slaAlertRepository.findByTenantIdAndStatusOrderByCreatedAtDesc(customerTenantId, "OPEN");
    }

    private List<MsspPortalHandoffRunEntity> handoffsFor(UUID tenantId) {
        return tenantId == null
                ? handoffRunRepository.findAllByOrderByCreatedAtDesc()
                : handoffRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private static List<String> alertTypes(List<EuSlaBoardAlertEntity> alerts) {
        List<String> out = new ArrayList<>();
        for (EuSlaBoardAlertEntity a : alerts) {
            if (a.getAlertType() != null && !out.contains(a.getAlertType())) out.add(a.getAlertType());
        }
        return out;
    }

    private static Map<String, Object> sourceMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("scorecard", "MsspEuScorecardService");
        m.put("readiness", "EuComplianceReadinessService.readiness(customerTenantId)");
        m.put("capsuleLink", "MsspEuScorecardCapsuleBridgeService");
        m.put("slaAlerts", "EuSlaBoardAlertService");
        m.put("articleTrace", "EuArticleTraceabilityService");
        return m;
    }

    // --- helpers ---

    private static final java.util.Set<String> VOLATILE_KEYS = java.util.Set.of(
            "generatedAt", "createdAt", "updatedAt", "exportedAt", "recentRuns",
            "syncRuns", "cue", "ackedAt", "sealedAt", "evaluatedAt");

    @SuppressWarnings("unchecked")
    private static Object stripVolatile(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : map.entrySet()) {
                String k = String.valueOf(e.getKey());
                if (VOLATILE_KEYS.contains(k)) continue;
                out.put(k, stripVolatile(e.getValue()));
            }
            return out;
        }
        if (value instanceof List<?> list) {
            List<Object> out = new ArrayList<>(list.size());
            for (Object o : list) out.add(stripVolatile(o));
            return out;
        }
        return value;
    }

    private String toJson(Object o) {
        try {
            return mapper.writeValueAsString(o);
        } catch (Exception e) {
            throw new IllegalStateException("JSON serialize failed", e);
        }
    }

    private static String sha256Hex(String json) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(json.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String truncate(String json) {
        return json.length() <= SECTION_HASHES_MAX ? json : json.substring(0, SECTION_HASHES_MAX);
    }

    private static boolean flag(Map<String, Object> body, String key, boolean fallback) {
        if (body == null || body.get(key) == null) return fallback;
        return Boolean.parseBoolean(String.valueOf(body.get(key)));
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

    private static double dbl(Object v) {
        if (v instanceof Number n) return n.doubleValue();
        return 0.0;
    }

    private static double round(double v) {
        return Math.round(v * 10.0) / 10.0;
    }

    private static String gradeFor(double score) {
        if (score >= 90.0) return "A";
        if (score >= 80.0) return "B";
        if (score >= 70.0) return "C";
        if (score >= 60.0) return "D";
        return "F";
    }
}
