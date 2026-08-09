package com.vulnscan.engine.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 350 — Continuous BOM inventory + SPDX-lite export (Dependency-Track deepen).
 * Rolls up stored CycloneDX components; optional SPDX 2.3-shaped JSON export — not DT SaaS.
 */
@Service
public class BomInventoryService {

    public static final String CUE =
            "BOM inventory lite — continuous component rollup + SPDX export cue; not Dependency-Track SaaS";

    private final SbomRepository sbomRepository;
    private final CycloneDxGenerator cycloneDxGenerator;
    private final ContinuousSbomService continuousSbomService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public BomInventoryService(SbomRepository sbomRepository,
                               CycloneDxGenerator cycloneDxGenerator,
                               ContinuousSbomService continuousSbomService,
                               AuditService auditService) {
        this.sbomRepository = sbomRepository;
        this.cycloneDxGenerator = cycloneDxGenerator;
        this.continuousSbomService = continuousSbomService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> inventory(Map<String, Object> body, UUID tenantId) {
        int limit = intOr(body, "limit", 100);
        UUID applicationId = parseUuid(body == null ? null : body.get("applicationId"));
        String q = body == null || body.get("q") == null ? null
                : String.valueOf(body.get("q")).trim().toLowerCase(Locale.ROOT);

        Map<String, Map<String, Object>> byKey = new LinkedHashMap<>();
        int sbomCount = 0;
        List<SbomEntity> sboms = sbomRepository.findAll().stream()
                .sorted(Comparator.comparing(SbomEntity::getCreatedAt,
                        Comparator.nullsLast(Comparator.reverseOrder())))
                .toList();
        for (SbomEntity s : sboms) {
            if (applicationId != null && !applicationId.equals(s.getApplicationId())) continue;
            sbomCount++;
            try {
                Map<String, String> comps = cycloneDxGenerator.extractComponents(s.getContent());
                for (Map.Entry<String, String> e : comps.entrySet()) {
                    String name = e.getKey() == null ? "" : e.getKey();
                    String ver = e.getValue() == null ? "" : e.getValue();
                    String key = name + "@" + ver;
                    if (q != null && !key.toLowerCase(Locale.ROOT).contains(q)) continue;
                    Map<String, Object> row = byKey.computeIfAbsent(key, k -> {
                        Map<String, Object> m = new LinkedHashMap<>();
                        m.put("name", name);
                        m.put("version", ver);
                        m.put("componentKey", key);
                        m.put("sbomRefs", 0);
                        m.put("lastSeenSbomId", null);
                        return m;
                    });
                    row.put("sbomRefs", ((Number) row.get("sbomRefs")).intValue() + 1);
                    row.put("lastSeenSbomId", s.getId().toString());
                }
            } catch (Exception ignored) {
            }
        }

        List<Map<String, Object>> items = new ArrayList<>(byKey.values());
        items.sort(Comparator.comparing((Map<String, Object> m) ->
                ((Number) m.getOrDefault("sbomRefs", 0)).intValue()).reversed());
        if (items.size() > limit) items = items.subList(0, limit);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sbomCount", sbomCount);
        out.put("uniqueComponents", byKey.size());
        out.put("count", items.size());
        out.put("items", items);
        out.put("continuousArmed", continuousSbomService.isArmed());
        out.put("applicationId", applicationId == null ? null : applicationId.toString());
        out.put("wave", 350);
        out.put("cue", CUE);
        out.put("euArticleTags", List.of("CRA-Art20"));
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> exportSpdx(UUID sbomId, UUID tenantId, String actor) {
        SbomEntity s = sbomRepository.findById(sbomId)
                .orElseThrow(() -> new IllegalArgumentException("SBOM not found"));
        try {
            ObjectNode spdx = mapper.createObjectNode();
            spdx.put("spdxVersion", "SPDX-2.3");
            spdx.put("dataLicense", "CC0-1.0");
            spdx.put("SPDXID", "SPDXRef-DOCUMENT");
            spdx.put("name", "vulnscan-" + (s.getTarget() == null ? sbomId : s.getTarget()));
            spdx.put("documentNamespace", "https://vulnscan.local/spdx/" + sbomId);
            spdx.put("created", Instant.now().toString());
            ArrayNode packages = mapper.createArrayNode();
            Map<String, String> comps = cycloneDxGenerator.extractComponents(s.getContent());
            int i = 0;
            for (Map.Entry<String, String> e : comps.entrySet()) {
                ObjectNode pkg = packages.addObject();
                pkg.put("SPDXID", "SPDXRef-Package-" + (++i));
                pkg.put("name", e.getKey());
                pkg.put("versionInfo", e.getValue() == null ? "" : e.getValue());
                pkg.put("downloadLocation", "NOASSERTION");
                pkg.put("filesAnalyzed", false);
            }
            // Also pull purls/licenses from raw CDX when present
            try {
                JsonNode root = mapper.readTree(s.getContent());
                if (root.has("components") && root.get("components").isArray()) {
                    int idx = 0;
                    for (JsonNode c : root.get("components")) {
                        if (idx >= packages.size()) break;
                        ObjectNode pkg = (ObjectNode) packages.get(idx++);
                        if (c.hasNonNull("purl")) pkg.put("externalRefsNote", c.get("purl").asText());
                        if (c.hasNonNull("licenses")) pkg.put("licenseConcluded", "NOASSERTION");
                    }
                }
            } catch (Exception ignored) {
            }
            spdx.set("packages", packages);
            String json = mapper.writerWithDefaultPrettyPrinter().writeValueAsString(spdx);
            auditService.record("SBOM_SPDX_EXPORT", actor, "Sbom", sbomId.toString(),
                    "packages=" + packages.size(), tenantId);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("sbomId", sbomId.toString());
            out.put("format", "SPDX-2.3");
            out.put("packageCount", packages.size());
            out.put("document", spdx);
            out.put("documentJson", json.length() > 4000 ? json.substring(0, 4000) + "…" : json);
            out.put("wave", 350);
            out.put("cue", CUE);
            return out;
        } catch (Exception e) {
            throw new IllegalStateException("SPDX export failed: " + e.getMessage(), e);
        }
    }

    private static int intOr(Map<String, Object> body, String key, int def) {
        if (body == null || body.get(key) == null) return def;
        try {
            return Math.max(1, Math.min(500, Integer.parseInt(String.valueOf(body.get(key)))));
        } catch (Exception e) {
            return def;
        }
    }

    private static UUID parseUuid(Object o) {
        if (o == null) return null;
        try {
            return UUID.fromString(String.valueOf(o).trim());
        } catch (Exception e) {
            return null;
        }
    }
}
