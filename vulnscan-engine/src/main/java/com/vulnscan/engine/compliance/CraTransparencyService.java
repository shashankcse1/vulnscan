package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.CraTransparencyConfigEntity;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.CraTransparencyConfigRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 139 — CRA Art.13/14 public transparency pages lite.
 * Manufacturer-facing support-period + vulnerability-disclosure policy surfaces —
 * not notified-body portal / not ENISA public registry SaaS / not full corporate website CMS.
 */
@Service
public class CraTransparencyService {

    public static final String CUE =
            "CRA public transparency lite — not notified-body portal / not ENISA public registry SaaS / not full corporate website CMS";

    private static final Duration SOON_EXPIRING = Duration.ofDays(90);

    private final CraTransparencyConfigRepository configRepository;
    private final CraProductRepository productRepository;
    private final CraNis2EvidenceService evidenceService;
    private final CvdDisclosureService cvdDisclosureService;
    private final AuditService auditService;

    public CraTransparencyService(CraTransparencyConfigRepository configRepository,
                                  CraProductRepository productRepository,
                                  @Autowired(required = false) CraNis2EvidenceService evidenceService,
                                  @Autowired(required = false) CvdDisclosureService cvdDisclosureService,
                                  AuditService auditService) {
        this.configRepository = configRepository;
        this.productRepository = productRepository;
        this.evidenceService = evidenceService;
        this.cvdDisclosureService = cvdDisclosureService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPublicProducts(UUID tenantId) {
        requirePublicEnabled(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CraProductEntity p : activeProducts(tenantId)) {
            items.add(publicProductView(p));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 139);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getPublicProduct(String remoteId, UUID tenantId) {
        requirePublicEnabled(tenantId);
        CraProductEntity p = requireActiveProduct(remoteId, tenantId);
        Map<String, Object> out = new LinkedHashMap<>(publicProductView(p));
        out.put("manufacturer", p.getManufacturer());
        out.put("productType", p.getProductType());
        out.put("description", p.getDescription());
        out.put("ceMarking", p.isCeMarking());
        out.put("wave", 139);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> supportPeriods(UUID tenantId) {
        requirePublicEnabled(tenantId);
        CraTransparencyConfigEntity config = configFor(tenantId);
        Instant now = Instant.now();
        List<Map<String, Object>> rows = new ArrayList<>();
        for (CraProductEntity p : activeProducts(tenantId)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("remoteId", p.getRemoteId());
            row.put("name", p.getName());
            row.put("version", p.getVersion());
            row.put("supportPeriodEnd", p.getSupportPeriodEnd() == null ? null : p.getSupportPeriodEnd().toString());
            row.put("status", p.getStatus());
            row.put("soonExpiring", isSoonExpiring(p, now));
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("orgName", config.getOrgName());
        out.put("supportPolicyUrl", config.getSupportPolicyUrl());
        out.put("count", rows.size());
        out.put("items", rows);
        out.put("wave", 139);
        out.put("cue", CUE);
        return out;
    }

    /** Wave 284 — iCalendar feed for ACTIVE product support-period end dates. */
    @Transactional(readOnly = true)
    public String supportPeriodsIcs(UUID tenantId) {
        requirePublicEnabled(tenantId);
        Instant now = Instant.now();
        String dtStamp = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'")
                .withZone(ZoneOffset.UTC).format(now);

        StringBuilder sb = new StringBuilder();
        sb.append("BEGIN:VCALENDAR\r\n");
        sb.append("VERSION:2.0\r\n");
        sb.append("PRODID:-//VulnScan//CRA Support Periods//EN\r\n");
        sb.append("CALSCALE:GREGORIAN\r\n");
        sb.append("METHOD:PUBLISH\r\n");

        for (CraProductEntity p : activeProducts(tenantId)) {
            if (p.getSupportPeriodEnd() == null) continue;
            String dtEnd = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'")
                    .withZone(ZoneOffset.UTC).format(p.getSupportPeriodEnd());
            sb.append("BEGIN:VEVENT\r\n");
            sb.append("UID:support-").append(p.getRemoteId()).append("@vulnscan.local\r\n");
            sb.append("DTSTAMP:").append(dtStamp).append("\r\n");
            sb.append("DTEND:").append(dtEnd).append("\r\n");
            sb.append("SUMMARY:").append(escapeIcsText(p.getName())).append("\r\n");
            sb.append("DESCRIPTION:CRA support period end for ").append(escapeIcsText(p.getRemoteId())).append("\r\n");
            sb.append("END:VEVENT\r\n");
        }

        sb.append("END:VCALENDAR\r\n");
        return sb.toString();
    }

    @Transactional(readOnly = true)
    public Map<String, Object> disclosurePolicy(UUID tenantId) {
        requirePublicEnabled(tenantId);
        CraTransparencyConfigEntity config = configFor(tenantId);
        Map<String, Object> cvd = cvdDisclosureService == null
                ? defaultCvdPolicy() : cvdDisclosureService.policy();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("framework", "EU CRA Art.11/13/14");
        out.put("orgName", config.getOrgName());
        out.put("contactEmail", config.getDisclosureEmail());
        out.put("policyUrl", config.getDisclosureUrl());
        out.put("acknowledgeHours", cvd.get("acknowledgeHours"));
        out.put("criticalFixHours", cvd.get("criticalFixHours"));
        out.put("triageSla", cvd.get("triageSla"));
        out.put("fixSla", cvd.get("fixSla"));
        out.put("reporterChannels", cvd.get("reporterChannels"));
        out.put("statusFlow", cvd.get("statusFlow"));
        out.put("supportPeriodPointer", cvd.get("supportPeriodPointer"));
        out.put("csafLink", cvd.get("csafLink"));
        out.put("wave", 139);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public String securityTxt(UUID tenantId) {
        requirePublicEnabled(tenantId);
        CraTransparencyConfigEntity config = configFor(tenantId);
        String email = config.getDisclosureEmail() == null ? "security@example.local" : config.getDisclosureEmail();
        String policy = config.getDisclosureUrl() == null
                ? "/api/v1/public/cra/disclosure-policy" : config.getDisclosureUrl();
        String support = config.getSupportPolicyUrl() == null
                ? "/api/v1/public/cra/support-periods" : config.getSupportPolicyUrl();

        StringBuilder sb = new StringBuilder();
        sb.append("# VulnScan CRA transparency security.txt (RFC 9116-ish lab cue)\n");
        sb.append("Contact: mailto:").append(email).append("\n");
        sb.append("Contact: ").append(email).append("\n");
        sb.append("Policy: ").append(policy).append("\n");
        sb.append("Acknowledgments: ").append(support).append("\n");
        sb.append("Calendar: /api/v1/public/cra/support-periods.ics\n");
        sb.append("Preferred-Languages: en\n");
        sb.append("Canonical: /api/v1/public/cra/security.txt\n");
        sb.append("# CRA Art.13/14 transparency lite — not ENISA registry / not full CMS\n");
        return sb.toString();
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        requirePublicEnabled(tenantId);
        Instant now = Instant.now();
        List<CraProductEntity> active = activeProducts(tenantId);
        int soonExpiring = 0;
        for (CraProductEntity p : active) {
            if (isSoonExpiring(p, now)) soonExpiring++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("activeProducts", active.size());
        out.put("soonExpiringSupport", soonExpiring);
        out.put("soonExpiringDays", SOON_EXPIRING.toDays());
        out.put("publicEnabled", configFor(tenantId).isPublicEnabled());
        out.put("orgName", configFor(tenantId).getOrgName());
        out.put("wave", 139);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> configPreview = seedConfig();
        Map<String, Object> productsResult = Map.of("upserted", 0, "skipped", true);

        CraTransparencyConfigEntity savedConfig = null;
        int productsUpserted = 0;

        if (!dryRun) {
            savedConfig = upsertConfig(tenantId, configPreview, forceSeed ? "SEED" : "SYNC", actor);
            if (evidenceService != null) {
                Map<String, Object> syncBody = new LinkedHashMap<>();
                syncBody.put("forceSeed", forceSeed);
                syncBody.put("dryRun", false);
                productsResult = evidenceService.syncProducts(syncBody, tenantId, actor);
                productsUpserted = productsResult.get("upserted") instanceof Number n ? n.intValue() : 0;
                markDemoSoonExpiring(tenantId);
            }
            auditService.record("CRA_TRANSPARENCY_SYNC", actor, "CraTransparencyConfig",
                    savedConfig.getId().toString(),
                    "productsUpserted=" + productsUpserted + " forceSeed=" + forceSeed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("config", dryRun ? configPreview : configView(savedConfig));
        out.put("productsUpserted", dryRun ? 0 : productsUpserted);
        out.put("products", productsResult);
        out.put("wave", 139);
        out.put("cue", dryRun
                ? "Would seed CRA transparency config + ensure ACTIVE products"
                : CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getConfig(UUID tenantId) {
        CraTransparencyConfigEntity config = configFor(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("config", configView(config));
        out.put("wave", 139);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> updateConfig(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null || body.isEmpty()) {
            throw new IllegalArgumentException("config body is required");
        }
        CraTransparencyConfigEntity config = configRepository.findByTenantId(tenantId)
                .orElseGet(() -> {
                    CraTransparencyConfigEntity c = new CraTransparencyConfigEntity();
                    c.setId(UUID.randomUUID());
                    c.setTenantId(tenantId);
                    c.setCreatedAt(Instant.now());
                    c.setSource("MANUAL");
                    return c;
                });

        if (body.get("orgName") != null) {
            config.setOrgName(String.valueOf(body.get("orgName")).trim());
        }
        if (body.get("disclosureEmail") != null) {
            config.setDisclosureEmail(String.valueOf(body.get("disclosureEmail")).trim());
        }
        if (body.get("disclosureUrl") != null) {
            config.setDisclosureUrl(String.valueOf(body.get("disclosureUrl")).trim());
        }
        if (body.get("supportPolicyUrl") != null) {
            config.setSupportPolicyUrl(String.valueOf(body.get("supportPolicyUrl")).trim());
        }
        if (body.get("publicEnabled") != null) {
            config.setPublicEnabled(Boolean.parseBoolean(String.valueOf(body.get("publicEnabled"))));
        }
        config.setUpdatedAt(Instant.now());
        configRepository.save(config);

        auditService.record("CRA_TRANSPARENCY_CONFIG", actor, "CraTransparencyConfig",
                config.getId().toString(), "updated publicEnabled=" + config.isPublicEnabled(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("updated", true);
        out.put("config", configView(config));
        out.put("wave", 139);
        out.put("cue", CUE);
        return out;
    }

    // --- helpers ---

    private void requirePublicEnabled(UUID tenantId) {
        CraTransparencyConfigEntity config = configFor(tenantId);
        if (!config.isPublicEnabled()) {
            throw new IllegalStateException("CRA transparency pages are disabled");
        }
    }

    private CraTransparencyConfigEntity configFor(UUID tenantId) {
        if (tenantId != null) {
            return configRepository.findByTenantId(tenantId)
                    .or(() -> configRepository.findAllByOrderByUpdatedAtDesc().stream().findFirst())
                    .orElseGet(this::defaultConfigEntity);
        }
        List<CraTransparencyConfigEntity> all = configRepository.findAllByOrderByUpdatedAtDesc();
        if (!all.isEmpty()) return all.get(0);
        return defaultConfigEntity();
    }

    private CraTransparencyConfigEntity defaultConfigEntity() {
        CraTransparencyConfigEntity c = new CraTransparencyConfigEntity();
        c.setId(UUID.randomUUID());
        c.setOrgName("VulnScan GmbH");
        c.setDisclosureEmail("security@vulnscan.local");
        c.setDisclosureUrl("/api/v1/public/cra/disclosure-policy");
        c.setSupportPolicyUrl("/api/v1/public/cra/support-periods");
        c.setPublicEnabled(true);
        c.setSource("DEFAULT");
        c.setCreatedAt(Instant.now());
        return c;
    }

    private Map<String, Object> seedConfig() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("orgName", "VulnScan GmbH");
        m.put("disclosureEmail", "security@vulnscan.local");
        m.put("disclosureUrl", "/api/v1/public/cra/disclosure-policy");
        m.put("supportPolicyUrl", "/api/v1/public/cra/support-periods");
        m.put("publicEnabled", true);
        return m;
    }

    private CraTransparencyConfigEntity upsertConfig(UUID tenantId, Map<String, Object> seed,
                                                     String source, String actor) {
        CraTransparencyConfigEntity c = configRepository.findByTenantId(tenantId)
                .orElseGet(CraTransparencyConfigEntity::new);
        if (c.getId() == null) {
            c.setId(UUID.randomUUID());
            c.setCreatedAt(Instant.now());
        }
        c.setTenantId(tenantId);
        c.setOrgName(String.valueOf(seed.get("orgName")));
        c.setDisclosureEmail(String.valueOf(seed.get("disclosureEmail")));
        c.setDisclosureUrl(String.valueOf(seed.get("disclosureUrl")));
        c.setSupportPolicyUrl(String.valueOf(seed.get("supportPolicyUrl")));
        c.setPublicEnabled(seed.get("publicEnabled") == null
                || Boolean.parseBoolean(String.valueOf(seed.get("publicEnabled"))));
        c.setSource(source);
        c.setUpdatedAt(Instant.now());
        return configRepository.save(c);
    }

    private void markDemoSoonExpiring(UUID tenantId) {
        productRepository.findByTenantIdAndRemoteId(tenantId, "edge-gateway-fw")
                .or(() -> productRepository.findByRemoteId("edge-gateway-fw"))
                .ifPresent(p -> {
                    p.setSupportPeriodEnd(Instant.now().plus(Duration.ofDays(60)));
                    p.setUpdatedAt(Instant.now());
                    productRepository.save(p);
                });
    }

    private List<CraProductEntity> activeProducts(UUID tenantId) {
        List<CraProductEntity> out = new ArrayList<>();
        for (CraProductEntity p : productsFor(tenantId)) {
            if ("ACTIVE".equalsIgnoreCase(p.getStatus())) {
                out.add(p);
            }
        }
        return out;
    }

    private CraProductEntity requireActiveProduct(String remoteId, UUID tenantId) {
        String rid = remoteId == null ? "" : remoteId.trim();
        CraProductEntity p = (tenantId == null
                ? productRepository.findByRemoteId(rid)
                : productRepository.findByTenantIdAndRemoteId(tenantId, rid)
                        .or(() -> productRepository.findByRemoteId(rid)))
                .orElseThrow(() -> new IllegalArgumentException("Product not found"));
        if (!"ACTIVE".equalsIgnoreCase(p.getStatus())) {
            throw new IllegalArgumentException("Product not found");
        }
        return p;
    }

    private List<CraProductEntity> productsFor(UUID tenantId) {
        if (tenantId == null) return productRepository.findAllByOrderByNameAsc();
        List<CraProductEntity> t = productRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return productRepository.findAllByOrderByNameAsc();
    }

    private boolean isSoonExpiring(CraProductEntity p, Instant now) {
        if (p.getSupportPeriodEnd() == null) return false;
        Instant threshold = now.plus(SOON_EXPIRING);
        return !p.getSupportPeriodEnd().isBefore(now) && !p.getSupportPeriodEnd().isAfter(threshold);
    }

    private Map<String, Object> publicProductView(CraProductEntity p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("remoteId", p.getRemoteId());
        m.put("name", p.getName());
        m.put("version", p.getVersion());
        m.put("supportPeriodEnd", p.getSupportPeriodEnd() == null ? null : p.getSupportPeriodEnd().toString());
        m.put("status", p.getStatus());
        return m;
    }

    private Map<String, Object> configView(CraTransparencyConfigEntity c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", c.getId() == null ? null : c.getId().toString());
        m.put("tenantId", c.getTenantId() == null ? null : c.getTenantId().toString());
        m.put("orgName", c.getOrgName());
        m.put("disclosureEmail", c.getDisclosureEmail());
        m.put("disclosureUrl", c.getDisclosureUrl());
        m.put("supportPolicyUrl", c.getSupportPolicyUrl());
        m.put("publicEnabled", c.isPublicEnabled());
        m.put("source", c.getSource());
        m.put("createdAt", c.getCreatedAt() == null ? null : c.getCreatedAt().toString());
        m.put("updatedAt", c.getUpdatedAt() == null ? null : c.getUpdatedAt().toString());
        return m;
    }

    private Map<String, Object> defaultCvdPolicy() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("acknowledgeHours", 24);
        out.put("criticalFixHours", 72);
        out.put("triageSla", "Acknowledge receipt and begin triage within 24 hours");
        out.put("fixSla", "Address critical vulnerabilities within 72 hours (lab cue — not legal advice)");
        out.put("reporterChannels", List.of("EMAIL", "FORM", "CSIRT", "INTERNAL"));
        out.put("statusFlow", List.of("RECEIVED", "TRIAGED", "FIXING", "FIXED", "DISCLOSED"));
        out.put("supportPeriodPointer", "cra_products.supportPeriodEnd");
        out.put("csafLink", "Optional CSAF advisory export via Wave 131 when FIXED/DISCLOSED");
        return out;
    }

    private static String escapeIcsText(String text) {
        if (text == null) return "";
        return text.replace("\\", "\\\\").replace(",", "\\,").replace(";", "\\;")
                .replace("\n", "\\n").replace("\r", "");
    }
}
