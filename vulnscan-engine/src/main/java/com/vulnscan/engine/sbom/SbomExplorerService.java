package com.vulnscan.engine.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 361 — SBOM explorer API lite (component search deepen).
 * Search components across stored BOMs by name/purl/license — not DT portfolio UI SaaS.
 */
@Service
public class SbomExplorerService {

    public static final String CUE =
            "SBOM explorer lite — component search across BOMs; not Dependency-Track portfolio UI SaaS";

    private final SbomRepository sbomRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public SbomExplorerService(SbomRepository sbomRepository, AuditService auditService) {
        this.sbomRepository = sbomRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> explore(Map<String, Object> body, UUID tenantId, String actor) {
        String q = body == null || body.get("q") == null ? ""
                : String.valueOf(body.get("q")).trim().toLowerCase(Locale.ROOT);
        String license = body == null || body.get("license") == null ? null
                : String.valueOf(body.get("license")).trim().toLowerCase(Locale.ROOT);
        UUID applicationId = parseUuid(body == null ? null : body.get("applicationId"));
        UUID sbomId = parseUuid(body == null ? null : body.get("sbomId"));
        int limit = 50;
        if (body != null && body.get("limit") != null) {
            try {
                limit = Math.max(1, Math.min(200, Integer.parseInt(String.valueOf(body.get("limit")))));
            } catch (Exception ignored) {
            }
        }

        List<Map<String, Object>> items = new ArrayList<>();
        int scannedSboms = 0;
        List<SbomEntity> sboms = sbomRepository.findAll().stream()
                .sorted(Comparator.comparing(SbomEntity::getCreatedAt,
                        Comparator.nullsLast(Comparator.reverseOrder())))
                .toList();
        for (SbomEntity s : sboms) {
            if (sbomId != null && !sbomId.equals(s.getId())) continue;
            if (applicationId != null && !applicationId.equals(s.getApplicationId())) continue;
            scannedSboms++;
            try {
                JsonNode root = mapper.readTree(s.getContent() == null ? "{}" : s.getContent());
                JsonNode comps = root.has("components") ? root.get("components")
                        : (root.has("packages") ? root.get("packages") : null);
                if (comps == null || !comps.isArray()) continue;
                for (JsonNode c : comps) {
                    String name = c.path("name").asText("");
                    String ver = c.path("version").asText(c.path("versionInfo").asText(""));
                    String purl = c.path("purl").asText("");
                    if (purl.isBlank() && c.has("externalRefs")) {
                        for (JsonNode ref : c.get("externalRefs")) {
                            if ("purl".equalsIgnoreCase(ref.path("referenceType").asText())) {
                                purl = ref.path("referenceLocator").asText("");
                            }
                        }
                    }
                    String lic = extractLicense(c);
                    String hay = (name + " " + ver + " " + purl + " " + lic).toLowerCase(Locale.ROOT);
                    if (!q.isEmpty() && !hay.contains(q)) continue;
                    if (license != null && !license.isEmpty()
                            && (lic == null || !lic.toLowerCase(Locale.ROOT).contains(license))) {
                        continue;
                    }
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("name", name);
                    row.put("version", ver);
                    row.put("purl", purl.isBlank() ? null : purl);
                    row.put("license", lic);
                    row.put("sbomId", s.getId().toString());
                    row.put("sbomTarget", s.getTarget());
                    row.put("format", s.getFormat());
                    row.put("applicationId", s.getApplicationId() == null ? null : s.getApplicationId().toString());
                    row.put("hasHash", c.has("hashes") && c.get("hashes").isArray() && !c.get("hashes").isEmpty());
                    items.add(row);
                    if (items.size() >= limit) break;
                }
            } catch (Exception ignored) {
            }
            if (items.size() >= limit) break;
        }

        auditService.record("SBOM_EXPLORER", actor, "SbomExplorer", "search",
                "hits=" + items.size() + " q=" + q, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("q", q.isEmpty() ? null : q);
        out.put("license", license);
        out.put("scannedSboms", scannedSboms);
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 361);
        out.put("cue", CUE);
        out.put("euArticleTags", List.of("CRA-Art20"));
        return out;
    }

    private static String extractLicense(JsonNode c) {
        if (c.has("licenseConcluded") && !c.get("licenseConcluded").asText().isBlank()) {
            return c.get("licenseConcluded").asText();
        }
        if (!c.has("licenses") || !c.get("licenses").isArray() || c.get("licenses").isEmpty()) return null;
        JsonNode first = c.get("licenses").get(0);
        if (first.has("license")) {
            JsonNode lic = first.get("license");
            if (lic.hasNonNull("id")) return lic.get("id").asText();
            if (lic.hasNonNull("name")) return lic.get("name").asText();
        }
        if (first.hasNonNull("expression")) return first.get("expression").asText();
        return null;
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
