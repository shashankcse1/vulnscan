package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.CsafAdvisoryEntity;
import com.vulnscan.core.entity.CsafSyncRunEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.OpenVexDocumentEntity;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.CsafAdvisoryRepository;
import com.vulnscan.core.repository.CsafSyncRunEntityRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.OpenVexDocumentRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 131 — CSAF 2.0 advisory export lite for CRA Art.10.
 * Structural CSAF-shaped JSON — not ENISA EVD submission SaaS / not full CSAF provider network.
 */
@Service
public class CsafAdvisoryExportService {

    public static final String CUE =
            "CSAF advisory export lite — not ENISA EVD submission SaaS / not full CSAF provider network / not Transparenz clone";

    private static final DateTimeFormatter CSAF_DATE = DateTimeFormatter.ISO_INSTANT;

    private final CsafAdvisoryRepository advisoryRepository;
    private final CsafSyncRunEntityRepository syncRunRepository;
    private final CraProductRepository craProductRepository;
    private final FindingRepository findingRepository;
    private final OpenVexDocumentRepository openVexDocumentRepository;
    private final CraNis2EvidenceService craEvidenceService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public CsafAdvisoryExportService(CsafAdvisoryRepository advisoryRepository,
                                     CsafSyncRunEntityRepository syncRunRepository,
                                     @Autowired(required = false) CraProductRepository craProductRepository,
                                     FindingRepository findingRepository,
                                     OpenVexDocumentRepository openVexDocumentRepository,
                                     @Autowired(required = false) CraNis2EvidenceService craEvidenceService,
                                     AuditService auditService) {
        this.advisoryRepository = advisoryRepository;
        this.syncRunRepository = syncRunRepository;
        this.craProductRepository = craProductRepository;
        this.findingRepository = findingRepository;
        this.openVexDocumentRepository = openVexDocumentRepository;
        this.craEvidenceService = craEvidenceService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listAdvisories(UUID tenantId, String q, String status,
                                              String category, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        String cat = category == null || category.isBlank() ? null : category.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CsafAdvisoryEntity e : advisoriesFor(tenantId)) {
            if (st != null && !st.equals(e.getStatus())) continue;
            if (cat != null && !cat.equals(e.getCategory())) continue;
            if (needle != null) {
                String hay = (e.getTitle() + " " + e.getRemoteId() + " "
                        + e.getTrackingId() + " " + nullToEmpty(e.getSeverity()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(advisoryView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CsafAdvisoryEntity> all = advisoriesFor(tenantId);
        int draft = 0, published = 0, withdrawn = 0;
        int vex = 0, advisory = 0;
        for (CsafAdvisoryEntity e : all) {
            switch (nullToEmpty(e.getStatus())) {
                case "PUBLISHED" -> published++;
                case "WITHDRAWN" -> withdrawn++;
                default -> draft++;
            }
            if ("CSAF_VEX".equals(e.getCategory())) vex++;
            else if ("SECURITY_ADVISORY".equals(e.getCategory())) advisory++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("draft", draft);
        out.put("published", published);
        out.put("withdrawn", withdrawn);
        out.put("csafVex", vex);
        out.put("securityAdvisory", advisory);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 131);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> syncAdvisories(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 10;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 50));
        }

        List<Map<String, Object>> seeds = seedAdvisories(limit);
        String mode = forceSeed ? "advisories-forceSeed" : "advisories-seed";
        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> s : seeds) {
                upserted.add(advisoryView(upsertAdvisory(tenantId, s, "SEED")));
            }
            recordRun(tenantId, mode, false, upserted.size(), 0, null, actor);
            auditService.record("CSAF_SYNC", actor, "CsafAdvisory", null,
                    "upserted=" + upserted.size() + " mode=" + mode, tenantId);
        } else {
            for (Map<String, Object> s : seeds) {
                upserted.add(s);
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("upserted", upserted.size());
        out.put("items", upserted);
        out.put("cue", dryRun ? "Would seed " + upserted.size() + " lab CSAF documents" : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> generateAdvisory(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String category = body == null || body.get("category") == null
                ? "CSAF_VEX" : String.valueOf(body.get("category")).trim().toUpperCase(Locale.ROOT);
        if (!"CSAF_VEX".equals(category) && !"SECURITY_ADVISORY".equals(category)) {
            throw new IllegalArgumentException("category must be CSAF_VEX or SECURITY_ADVISORY");
        }

        UUID productId = parseUuid(body, "productId");
        CraProductEntity product = resolveProduct(tenantId, productId);
        String productName = product == null ? "vulnscan-lab-product" : product.getName();

        List<FindingEntity> findings = resolveFindings(body, tenantId);
        List<String> cves = collectCves(body, findings);
        if (cves.isEmpty()) {
            cves = List.of("CVE-2024-3094", "CVE-2023-44487");
        }

        Instant now = Instant.now();
        String trackingId = "VS-CSA-" + now.toEpochMilli();
        String remoteId = "generated-" + trackingId.toLowerCase(Locale.ROOT);
        String title = buildTitle(category, productName, cves.size());
        Map<String, Object> document = buildCsafDocument(category, trackingId, title, productName, cves, now, findings);

        Map<String, Object> preview = advisoryPreview(remoteId, trackingId, title, category,
                product, cves.size(), document);

        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", true);
            out.put("generated", 0);
            out.put("preview", preview);
            out.put("document", document);
            out.put("cveCount", cves.size());
            out.put("cue", "Would generate CSAF document with " + cves.size() + " CVE(s)");
            return out;
        }

        CsafAdvisoryEntity entity = new CsafAdvisoryEntity();
        entity.setId(UUID.randomUUID());
        entity.setTenantId(tenantId);
        entity.setRemoteId(remoteId);
        entity.setTrackingId(trackingId);
        entity.setTitle(title);
        entity.setCategory(category);
        entity.setProductId(product == null ? null : product.getId());
        entity.setSeverity(highestSeverity(findings, cves));
        entity.setStatus("DRAFT");
        entity.setCveCount(cves.size());
        entity.setSource("GENERATED");
        entity.setDocumentJson(toJson(document));
        entity.setCreatedAt(now);
        entity.setUpdatedAt(now);
        advisoryRepository.save(entity);

        recordRun(tenantId, "generate", false, 1, 0, trackingId, actor);
        auditService.record("CSAF_GENERATE", actor, "CsafAdvisory", entity.getId().toString(),
                "trackingId=" + trackingId + " cveCount=" + cves.size(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", false);
        out.put("generated", 1);
        out.put("advisory", advisoryView(entity));
        out.put("document", document);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> publishAdvisory(UUID id, Map<String, Object> body,
                                               UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean confirmAction = body != null
                && Boolean.parseBoolean(String.valueOf(body.get("confirmAction")));

        CsafAdvisoryEntity entity = advisoryRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Advisory not found"));
        if (tenantId != null && entity.getTenantId() != null && !tenantId.equals(entity.getTenantId())) {
            throw new IllegalArgumentException("Advisory not found");
        }
        if ("WITHDRAWN".equals(entity.getStatus())) {
            throw new IllegalArgumentException("Cannot publish withdrawn advisory");
        }

        Instant now = Instant.now();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", entity.getId().toString());
        out.put("trackingId", entity.getTrackingId());
        out.put("currentStatus", entity.getStatus());
        out.put("dryRun", dryRun);

        if (dryRun || !confirmAction) {
            out.put("wouldPublish", true);
            out.put("wouldStatus", "PUBLISHED");
            out.put("wouldPublishedAt", now.toString());
            out.put("cue", dryRun
                    ? "Publish dry-run — set dryRun=false and confirmAction=true to mark PUBLISHED (no ENISA HTTP)"
                    : "Publish requires confirmAction=true (no live ENISA submission)");
            return out;
        }

        entity.setStatus("PUBLISHED");
        entity.setPublishedAt(now);
        entity.setUpdatedAt(now);
        advisoryRepository.save(entity);
        recordRun(tenantId, "publish", false, 0, 1, entity.getTrackingId(), actor);
        auditService.record("CSAF_PUBLISH", actor, "CsafAdvisory", entity.getId().toString(),
                "trackingId=" + entity.getTrackingId(), tenantId);

        out.put("published", true);
        out.put("status", entity.getStatus());
        out.put("publishedAt", entity.getPublishedAt().toString());
        out.put("cue", "Marked PUBLISHED locally — " + CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> exportAdvisory(UUID id, UUID tenantId) {
        CsafAdvisoryEntity entity = advisoryRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Advisory not found"));
        if (tenantId != null && entity.getTenantId() != null && !tenantId.equals(entity.getTenantId())) {
            throw new IllegalArgumentException("Advisory not found");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", entity.getId().toString());
        out.put("remoteId", entity.getRemoteId());
        out.put("trackingId", entity.getTrackingId());
        out.put("title", entity.getTitle());
        out.put("category", entity.getCategory());
        out.put("status", entity.getStatus());
        out.put("cveCount", entity.getCveCount());
        out.put("publishedAt", entity.getPublishedAt() == null ? null : entity.getPublishedAt().toString());
        if (entity.getDocumentJson() != null && !entity.getDocumentJson().isBlank()) {
            try {
                out.put("document", mapper.readValue(entity.getDocumentJson(), Map.class));
            } catch (Exception ex) {
                out.put("documentRaw", entity.getDocumentJson());
            }
        }
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> providerMetadata() {
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("canonical_url", "https://vulnscan.local/.well-known/csaf/provider-metadata.json");
        meta.put("list_url", "https://vulnscan.local/api/v1/compliance/csaf/advisories");
        meta.put("provider_metadata_version", "2.0");
        meta.put("publisher", Map.of(
                "category", "vendor",
                "name", "VulnScan",
                "namespace", "vulnscan"));
        meta.put("services", List.of(
                Map.of("summary", "CSAF advisory export lite", "type", "csaf_vex"),
                Map.of("summary", "Security advisory export lite", "type", "security_advisory")));
        meta.put("wave", 131);
        meta.put("cue", CUE);
        return meta;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        boolean publishDryRun = body == null || body.get("publishDryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("publishDryRun")));
        String category = body == null || body.get("category") == null
                ? "CSAF_VEX" : String.valueOf(body.get("category")).trim().toUpperCase(Locale.ROOT);

        int craSeeded = 0;
        if (craEvidenceService != null && !dryRun) {
            Map<String, Object> craSync = craEvidenceService.syncProducts(
                    Map.of("forceSeed", forceSeed, "dryRun", false), tenantId, actor);
            craSeeded = craSync.get("upserted") instanceof Number n ? n.intValue() : 0;
        }

        Map<String, Object> sync = syncAdvisories(
                Map.of("forceSeed", forceSeed, "dryRun", dryRun), tenantId, actor);

        Map<String, Object> genBody = new LinkedHashMap<>();
        genBody.put("category", category);
        genBody.put("dryRun", dryRun);
        UUID productId = parseUuid(body, "productId");
        if (productId != null) {
            genBody.put("productId", productId.toString());
        } else {
            CraProductEntity first = firstProduct(tenantId);
            if (first != null) genBody.put("productId", first.getId().toString());
        }
        Map<String, Object> generated = generateAdvisory(genBody, tenantId, actor);

        int published = 0;
        if (!dryRun && !publishDryRun && generated.get("advisory") instanceof Map<?, ?> adv
                && adv.get("id") != null) {
            UUID advId = UUID.fromString(String.valueOf(adv.get("id")));
            Map<String, Object> pub = publishAdvisory(advId,
                    Map.of("dryRun", false, "confirmAction", true), tenantId, actor);
            if (Boolean.TRUE.equals(pub.get("published"))) published = 1;
        }

        if (!dryRun) {
            recordRun(tenantId, publishDryRun ? "pull-mapped" : "pull-mapped-publish",
                    false, (Integer) sync.get("upserted") + 1, published,
                    "craSeeded=" + craSeeded, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("craProductsSeeded", craSeeded);
        out.put("advisoriesUpserted", sync.get("upserted"));
        out.put("generated", generated.get("generated"));
        out.put("published", published);
        out.put("publishDryRun", publishDryRun);
        out.put("summary", dryRun ? Map.of("cue", "dry-run") : summary(tenantId));
        out.put("cue", dryRun
                ? "Would seed CRA products, sync CSAF lab docs, generate from CRITICAL CVEs"
                : "CSAF pull-mapped complete (" + CUE + ")");
        return out;
    }

    private Map<String, Object> buildCsafDocument(String category, String trackingId, String title,
                                                   String productName, List<String> cves, Instant now,
                                                   List<FindingEntity> findings) {
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("wave", 131);
        doc.put("cue", CUE);

        Map<String, Object> document = new LinkedHashMap<>();
        document.put("category", "CSAF_VEX".equals(category) ? "csaf_vex" : "security_advisory");
        document.put("title", title);
        document.put("lang", "en");
        Map<String, Object> publisher = new LinkedHashMap<>();
        publisher.put("category", "vendor");
        publisher.put("name", "VulnScan");
        publisher.put("namespace", "vulnscan");
        document.put("publisher", publisher);
        Map<String, Object> tracking = new LinkedHashMap<>();
        tracking.put("id", trackingId);
        tracking.put("version", "1.0.0");
        tracking.put("initial_release_date", CSAF_DATE.format(now));
        tracking.put("current_release_date", CSAF_DATE.format(now));
        tracking.put("revision_history", List.of(Map.of(
                "number", "1.0.0",
                "date", CSAF_DATE.format(now),
                "summary", "Initial VulnScan CSAF lite export")));
        document.put("tracking", tracking);
        doc.put("document", document);

        Map<String, Object> productTree = new LinkedHashMap<>();
        productTree.put("branches", List.of(Map.of(
                "category", "product_name",
                "name", productName)));
        doc.put("product_tree", productTree);

        List<Map<String, Object>> openVexCue = new ArrayList<>();
        for (OpenVexDocumentEntity vex : openVexFor(null)) {
            openVexCue.add(Map.of("remoteId", vex.getRemoteId(), "name", vex.getName()));
            if (openVexCue.size() >= 3) break;
        }
        if (!openVexCue.isEmpty()) {
            doc.put("openVexCue", openVexCue);
        }

        List<Map<String, Object>> vulnerabilities = new ArrayList<>();
        for (String cve : cves) {
            FindingEntity match = findings.stream()
                    .filter(f -> cve.equalsIgnoreCase(nullToEmpty(f.getCveId())))
                    .findFirst().orElse(null);
            Map<String, Object> vuln = new LinkedHashMap<>();
            vuln.put("cve", cve);
            Map<String, Object> score = new LinkedHashMap<>();
            score.put("cvss_v3", Map.of(
                    "baseScore", match == null ? 7.5 : scoreFor(match),
                    "baseSeverity", match == null ? "HIGH" : severityLabel(match.getSeverity()),
                    "vectorString", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"));
            vuln.put("scores", List.of(score));
            vuln.put("remediations", List.of(Map.of(
                    "category", "vendor_fix",
                    "details", "Upgrade affected component or apply vendor patch for " + cve)));
            vuln.put("product_status", Map.of("known_affected", List.of(productName)));
            if (match != null && match.getRemediation() != null && !match.getRemediation().isBlank()) {
                vuln.put("notes", match.getRemediation());
            }
            vulnerabilities.add(vuln);
        }
        doc.put("vulnerabilities", vulnerabilities);
        return doc;
    }

    private CsafAdvisoryEntity upsertAdvisory(UUID tenantId, Map<String, Object> seed, String source) {
        String remoteId = String.valueOf(seed.get("remoteId"));
        CsafAdvisoryEntity e = (tenantId == null
                ? advisoryRepository.findByRemoteIdAndTenantId(remoteId, null)
                : advisoryRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .or(() -> advisoryRepository.findByRemoteIdAndTenantId(remoteId, tenantId))
                .orElseGet(CsafAdvisoryEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setTrackingId(String.valueOf(seed.get("trackingId")));
        e.setTitle(String.valueOf(seed.get("title")));
        e.setCategory(String.valueOf(seed.get("category")));
        if (seed.get("productId") instanceof UUID pid) {
            e.setProductId(pid);
        } else if (seed.get("productRemoteId") != null && craProductRepository != null) {
            String pr = String.valueOf(seed.get("productRemoteId"));
            craProductRepository.findByTenantIdAndRemoteId(tenantId, pr)
                    .or(() -> craProductRepository.findByRemoteId(pr))
                    .ifPresent(p -> e.setProductId(p.getId()));
        }
        e.setSeverity(seed.get("severity") == null ? null : String.valueOf(seed.get("severity")));
        e.setStatus(seed.get("status") == null ? "DRAFT" : String.valueOf(seed.get("status")));
        e.setCveCount(seed.get("cveCount") instanceof Number n ? n.intValue() : 1);
        e.setSource(source);
        Map<String, Object> document = seed.get("document") instanceof Map<?, ?> m
                ? castMap(m) : buildSeedDocument(seed);
        e.setDocumentJson(toJson(document));
        e.setUpdatedAt(Instant.now());
        return advisoryRepository.save(e);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> castMap(Map<?, ?> m) {
        return (Map<String, Object>) m;
    }

    private Map<String, Object> buildSeedDocument(Map<String, Object> seed) {
        Instant now = Instant.now();
        String category = String.valueOf(seed.get("category"));
        String trackingId = String.valueOf(seed.get("trackingId"));
        String title = String.valueOf(seed.get("title"));
        String productName = seed.get("productName") == null
                ? "vulnscan-lab-product" : String.valueOf(seed.get("productName"));
        @SuppressWarnings("unchecked")
        List<String> cves = seed.get("cves") instanceof List<?> l
                ? (List<String>) l : List.of("CVE-2024-3094");
        return buildCsafDocument(category, trackingId, title, productName, cves, now, List.of());
    }

    private List<Map<String, Object>> seedAdvisories(int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(seedEntry("csaf-lab-vex-openssl-001", "VS-LAB-VEX-001",
                "VulnScan Server — OpenSSL xz backdoor VEX (lab)", "CSAF_VEX",
                "VulnScan Server", List.of("CVE-2024-3094"), "HIGH", "vulnscan-server"));
        out.add(seedEntry("csaf-lab-advisory-edge-002", "VS-LAB-SA-002",
                "Edge Gateway — HTTP/2 Rapid Reset advisory (lab)", "SECURITY_ADVISORY",
                "Edge Gateway Firmware", List.of("CVE-2023-44487"), "CRITICAL", "edge-gateway-fw"));
        out.add(seedEntry("csaf-lab-vex-mobile-003", "VS-LAB-VEX-003",
                "Mobile SDK — libwebp heap overflow VEX (lab)", "CSAF_VEX",
                "Mobile Security SDK", List.of("CVE-2023-4863"), "HIGH", "mobile-sdk"));
        return out.subList(0, Math.min(limit, out.size()));
    }

    private Map<String, Object> seedEntry(String remoteId, String trackingId, String title,
                                           String category, String productName, List<String> cves,
                                           String severity, String productRemoteId) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("remoteId", remoteId);
        m.put("trackingId", trackingId);
        m.put("title", title);
        m.put("category", category);
        m.put("productName", productName);
        m.put("productRemoteId", productRemoteId);
        m.put("cves", cves);
        m.put("severity", severity);
        m.put("status", "DRAFT");
        m.put("cveCount", cves.size());
        return m;
    }

    private List<FindingEntity> resolveFindings(Map<String, Object> body, UUID tenantId) {
        List<FindingEntity> out = new ArrayList<>();
        if (body != null && body.get("findingIds") instanceof List<?> ids) {
            for (Object id : ids) {
                try {
                    findingRepository.findById(UUID.fromString(String.valueOf(id)))
                            .ifPresent(out::add);
                } catch (IllegalArgumentException ignored) {
                }
            }
            if (!out.isEmpty()) return out;
        }
        if (body != null && body.get("cve") != null) {
            String cve = String.valueOf(body.get("cve")).trim();
            for (FindingEntity f : findingsFor(tenantId)) {
                if (cve.equalsIgnoreCase(nullToEmpty(f.getCveId()))) {
                    out.add(f);
                    break;
                }
            }
            return out;
        }
        for (FindingEntity f : findingsFor(tenantId)) {
            if (f.getSeverity() == Severity.CRITICAL && f.getCveId() != null && !f.getCveId().isBlank()) {
                out.add(f);
                if (out.size() >= 5) break;
            }
        }
        return out;
    }

    private List<String> collectCves(Map<String, Object> body, List<FindingEntity> findings) {
        Set<String> cves = new LinkedHashSet<>();
        if (body != null && body.get("cve") != null) {
            cves.add(String.valueOf(body.get("cve")).trim().toUpperCase(Locale.ROOT));
        }
        for (FindingEntity f : findings) {
            if (f.getCveId() != null && !f.getCveId().isBlank()) {
                cves.add(f.getCveId().trim().toUpperCase(Locale.ROOT));
            }
        }
        return new ArrayList<>(cves);
    }

    private CraProductEntity resolveProduct(UUID tenantId, UUID productId) {
        if (productId == null || craProductRepository == null) return firstProduct(tenantId);
        return craProductRepository.findById(productId).orElse(firstProduct(tenantId));
    }

    private CraProductEntity firstProduct(UUID tenantId) {
        if (craProductRepository == null) return null;
        if (tenantId != null) {
            List<CraProductEntity> t = craProductRepository.findByTenantIdOrderByNameAsc(tenantId);
            if (!t.isEmpty()) return t.get(0);
        }
        List<CraProductEntity> all = craProductRepository.findAllByOrderByNameAsc();
        return all.isEmpty() ? null : all.get(0);
    }

    private List<FindingEntity> findingsFor(UUID tenantId) {
        if (tenantId == null) return findingRepository.findTop200ByOrderByRiskScoreDesc();
        return findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
    }

    private List<CsafAdvisoryEntity> advisoriesFor(UUID tenantId) {
        if (tenantId == null) return advisoryRepository.findAllByOrderByCreatedAtDesc();
        List<CsafAdvisoryEntity> t = advisoryRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return advisoryRepository.findAllByOrderByCreatedAtDesc();
    }

    private List<OpenVexDocumentEntity> openVexFor(UUID tenantId) {
        if (tenantId == null) return openVexDocumentRepository.findAllByOrderByNameAsc();
        List<OpenVexDocumentEntity> t = openVexDocumentRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return openVexDocumentRepository.findAllByOrderByNameAsc();
    }

    private Map<String, Object> advisoryView(CsafAdvisoryEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("trackingId", e.getTrackingId());
        m.put("title", e.getTitle());
        m.put("category", e.getCategory());
        m.put("productId", e.getProductId() == null ? null : e.getProductId().toString());
        m.put("severity", e.getSeverity());
        m.put("status", e.getStatus());
        m.put("cveCount", e.getCveCount());
        m.put("source", e.getSource());
        m.put("publishedAt", e.getPublishedAt() == null ? null : e.getPublishedAt().toString());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        return m;
    }

    private Map<String, Object> advisoryPreview(String remoteId, String trackingId, String title,
                                                   String category, CraProductEntity product,
                                                   int cveCount, Map<String, Object> document) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("remoteId", remoteId);
        m.put("trackingId", trackingId);
        m.put("title", title);
        m.put("category", category);
        m.put("productId", product == null ? null : product.getId().toString());
        m.put("cveCount", cveCount);
        m.put("documentTrackingId", ((Map<?, ?>) ((Map<?, ?>) document.get("document")).get("tracking")).get("id"));
        return m;
    }

    private String buildTitle(String category, String productName, int cveCount) {
        String kind = "CSAF_VEX".equals(category) ? "VEX" : "Security Advisory";
        return productName + " — " + kind + " (" + cveCount + " CVE" + (cveCount == 1 ? "" : "s") + ")";
    }

    private String highestSeverity(List<FindingEntity> findings, List<String> cves) {
        if (findings.isEmpty()) return "HIGH";
        Severity max = Severity.INFO;
        for (FindingEntity f : findings) {
            if (f.getSeverity() != null && f.getSeverity().ordinal() > max.ordinal()) {
                max = f.getSeverity();
            }
        }
        return severityLabel(max);
    }

    private double scoreFor(FindingEntity f) {
        return switch (f.getSeverity() == null ? Severity.MEDIUM : f.getSeverity()) {
            case CRITICAL -> 9.8;
            case HIGH -> 8.1;
            case MEDIUM -> 5.5;
            case LOW -> 3.1;
            default -> 0.0;
        };
    }

    private String severityLabel(Severity s) {
        return s == null ? "MEDIUM" : s.name();
    }

    private UUID parseUuid(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        try {
            return UUID.fromString(String.valueOf(body.get(key)));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<CsafSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CsafSyncRunEntity r : runs) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("published", r.getPublished());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun,
                           int upserted, int published, String detail, String actor) {
        CsafSyncRunEntity r = new CsafSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setPublished(published);
        r.setDetail(detail);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private String toJson(Object o) {
        try {
            return mapper.writeValueAsString(o);
        } catch (Exception e) {
            return "{}";
        }
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
