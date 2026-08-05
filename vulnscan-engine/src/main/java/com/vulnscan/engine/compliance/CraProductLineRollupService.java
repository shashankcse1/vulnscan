package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 290 — CRA product-line Annex VII rollup lite.
 * Groups products by productLine in rawJson — not notified-body / not full Annex VII CMS.
 */
@Service
public class CraProductLineRollupService {

    public static final String CUE =
            "CRA product-line Annex VII rollup lite — grouped lab products; not notified-body / not full Annex VII CMS";

    private final CraProductRepository productRepository;
    private final ObjectProvider<CraNis2EvidenceService> evidenceServiceProvider;
    private final ObjectProvider<CraTechnicalDossierService> dossierServiceProvider;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public CraProductLineRollupService(CraProductRepository productRepository,
                                       ObjectProvider<CraNis2EvidenceService> evidenceServiceProvider,
                                       ObjectProvider<CraTechnicalDossierService> dossierServiceProvider,
                                       AuditService auditService) {
        this.productRepository = productRepository;
        this.evidenceServiceProvider = evidenceServiceProvider;
        this.dossierServiceProvider = dossierServiceProvider;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId) {
        Map<String, Object> rollups = buildRollups(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("lineCount", rollups.get("lineCount"));
        out.put("lines", rollups.get("lines"));
        out.put("wave", 290);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        Map<String, Object> rollups = buildRollups(tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> lines = (List<Map<String, Object>>) rollups.get("lines");
        int products = 0;
        for (Map<String, Object> line : lines) {
            products += line.get("memberCount") instanceof Number n ? n.intValue() : 0;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("lineCount", lines.size());
        out.put("productCount", products);
        out.put("lines", lines);
        out.put("wave", 290);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        int productsEnsured = 0;
        int linesTagged = 0;

        if (!dryRun && forceSeed) {
            CraNis2EvidenceService evidence = evidenceServiceProvider.getIfAvailable();
            if (evidence != null) {
                Map<String, Object> sync = evidence.syncProducts(
                        Map.of("forceSeed", true, "dryRun", false, "limit", 4), tenantId, actor);
                productsEnsured = sync.get("upserted") instanceof Number n ? n.intValue() : 0;
            }
            linesTagged = tagProductLines(tenantId);
            auditService.record("CRA_PRODUCT_LINE_ROLLUP_SYNC", actor, "CraProductLineRollup", null,
                    "products=" + productsEnsured + " linesTagged=" + linesTagged, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("productsEnsured", dryRun ? 0 : productsEnsured);
        out.put("linesTagged", dryRun ? 0 : linesTagged);
        out.put("lines", dryRun ? buildRollups(tenantId).get("lines") : buildRollups(tenantId).get("lines"));
        out.put("wave", 290);
        out.put("cue", dryRun
                ? "Would sync products and tag productLine in rawJson (lab DEMO-FAMILY / EDGE-FAMILY)"
                : CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> exportLine(String line, UUID tenantId) {
        String lineKey = line == null ? "UNASSIGNED" : line.trim().toUpperCase(Locale.ROOT);
        Map<String, Object> rollups = buildRollups(tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> lines = (List<Map<String, Object>>) rollups.get("lines");

        Map<String, Object> found = null;
        for (Map<String, Object> l : lines) {
            if (lineKey.equals(String.valueOf(l.get("productLine")))) {
                found = l;
                break;
            }
        }
        if (found == null) {
            throw new IllegalArgumentException("Product line not found: " + lineKey);
        }

        Map<String, Object> pack = new LinkedHashMap<>();
        pack.put("format", "CRA_PRODUCT_LINE_EXPORT");
        pack.put("wave", 290);
        pack.put("generatedAt", Instant.now().toString());
        pack.put("productLine", lineKey);
        pack.put("members", found.get("members"));
        pack.put("memberCount", found.get("memberCount"));
        pack.put("avgCompleteness", found.get("avgCompleteness"));
        pack.put("sharedSupportCue", "Support-period watch + CVD policy per product (Wave 147/133)");
        pack.put("sharedCvdCue", "Coordinated vulnerability disclosure per product line — not ENISA filing");
        pack.put("cue", CUE);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "READY");
        out.put("export", pack);
        out.put("wave", 290);
        out.put("cue", CUE);
        return out;
    }

    private int tagProductLines(UUID tenantId) {
        int tagged = 0;
        Map<String, String> lineMap = Map.of(
                "vulnscan-server", "DEMO-FAMILY",
                "edge-gateway-fw", "DEMO-FAMILY",
                "mobile-sdk", "EDGE-FAMILY",
                "iot-sensor-hub", "EDGE-FAMILY");
        for (CraProductEntity p : productsFor(tenantId)) {
            String line = lineMap.get(p.getRemoteId());
            if (line == null) continue;
            Map<String, Object> raw = parseRawJson(p.getRawJson());
            raw.put("productLine", line);
            try {
                p.setRawJson(mapper.writeValueAsString(raw));
                p.setUpdatedAt(Instant.now());
                productRepository.save(p);
                tagged++;
            } catch (Exception ignored) {
            }
        }
        return tagged;
    }

    private Map<String, Object> buildRollups(UUID tenantId) {
        Map<String, List<Map<String, Object>>> byLine = new LinkedHashMap<>();
        for (CraProductEntity p : productsFor(tenantId)) {
            if (!"ACTIVE".equals(p.getStatus()) && !"DRAFT".equals(p.getStatus())) continue;
            Map<String, Object> raw = parseRawJson(p.getRawJson());
            String line = raw.get("productLine") == null
                    ? "UNASSIGNED" : String.valueOf(raw.get("productLine"));
            byLine.computeIfAbsent(line, k -> new ArrayList<>()).add(productView(p, raw));
        }

        List<Map<String, Object>> lines = new ArrayList<>();
        for (Map.Entry<String, List<Map<String, Object>>> e : byLine.entrySet()) {
            List<Map<String, Object>> members = e.getValue();
            double avgCompleteness = avgDossierCompleteness(members, tenantId);
            Map<String, Object> line = new LinkedHashMap<>();
            line.put("productLine", e.getKey());
            line.put("memberCount", members.size());
            line.put("members", members);
            line.put("avgCompleteness", avgCompleteness);
            line.put("supportCue", "Shared support-period policy cue per line — not notified-body CMS");
            lines.add(line);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("lineCount", lines.size());
        out.put("lines", lines);
        return out;
    }

    private double avgDossierCompleteness(List<Map<String, Object>> members, UUID tenantId) {
        if (members.isEmpty()) return 0.0;
        CraTechnicalDossierService dossier = dossierServiceProvider.getIfAvailable();
        if (dossier == null) return 0.0;
        try {
            Map<String, Object> s = dossier.summary(tenantId);
            if (s.get("avgCompletenessPercent") instanceof Number n) {
                return Math.round(n.doubleValue() * 10.0) / 10.0;
            }
        } catch (Exception ignored) {
        }
        return 0.0;
    }

    private Map<String, Object> productView(CraProductEntity p, Map<String, Object> raw) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("remoteId", p.getRemoteId());
        v.put("name", p.getName());
        v.put("productType", p.getProductType());
        v.put("status", p.getStatus());
        v.put("productLine", raw.get("productLine"));
        return v;
    }

    private List<CraProductEntity> productsFor(UUID tenantId) {
        if (tenantId == null) return productRepository.findAllByOrderByNameAsc();
        List<CraProductEntity> t = productRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return productRepository.findAllByOrderByNameAsc();
    }

    private Map<String, Object> parseRawJson(String json) {
        if (json == null || json.isBlank()) return new LinkedHashMap<>();
        try {
            return mapper.readValue(json, new TypeReference<>() {});
        } catch (Exception e) {
            return new LinkedHashMap<>();
        }
    }
}
