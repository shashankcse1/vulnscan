package com.vulnscan.engine.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 353 — SBOM component hash integrity cues (Dependency-Track hash deepen).
 * Reports missing/present sha256/sha1/md5 on CycloneDX components — not binary verify SaaS.
 */
@Service
public class SbomHashIntegrityService {

    public static final String CUE =
            "SBOM hash integrity lite — component hash presence cues; not binary verify / not Rekor";

    private final SbomRepository sbomRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public SbomHashIntegrityService(SbomRepository sbomRepository, AuditService auditService) {
        this.sbomRepository = sbomRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        UUID sbomId = parseUuid(body == null ? null : body.get("sbomId"));
        int minCoveragePercent = intOr(body, "minCoveragePercent", 50);
        int limit = intOr(body, "limit", 50);

        List<SbomEntity> targets = new ArrayList<>();
        if (sbomId != null) {
            SbomEntity s = sbomRepository.findById(sbomId)
                    .orElseThrow(() -> new IllegalArgumentException("SBOM not found"));
            targets.add(s);
        } else {
            sbomRepository.findAll().stream().limit(25).forEach(targets::add);
        }

        int components = 0;
        int withHash = 0;
        List<Map<String, Object>> missing = new ArrayList<>();
        List<Map<String, Object>> perSbom = new ArrayList<>();

        for (SbomEntity s : targets) {
            int c = 0, h = 0;
            try {
                JsonNode root = mapper.readTree(s.getContent() == null ? "{}" : s.getContent());
                if (root.has("components") && root.get("components").isArray()) {
                    for (JsonNode comp : root.get("components")) {
                        c++;
                        components++;
                        boolean has = hasHash(comp);
                        if (has) {
                            h++;
                            withHash++;
                        } else if (missing.size() < limit) {
                            Map<String, Object> row = new LinkedHashMap<>();
                            row.put("sbomId", s.getId().toString());
                            row.put("name", comp.path("name").asText(""));
                            row.put("version", comp.path("version").asText(""));
                            row.put("purl", comp.path("purl").asText(null));
                            missing.add(row);
                        }
                    }
                }
            } catch (Exception ignored) {
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("sbomId", s.getId().toString());
            row.put("target", s.getTarget());
            row.put("components", c);
            row.put("withHash", h);
            row.put("coveragePercent", c == 0 ? 100 : (h * 100 / c));
            perSbom.add(row);
        }

        int coverage = components == 0 ? 100 : (withHash * 100 / components);
        boolean passed = coverage >= minCoveragePercent;

        if (!dryRun) {
            auditService.record("SBOM_HASH_INTEGRITY", actor, "SbomHashIntegrity",
                    sbomId == null ? "batch" : sbomId.toString(),
                    "coverage=" + coverage + " passed=" + passed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("passed", passed);
        out.put("components", components);
        out.put("withHash", withHash);
        out.put("missingHash", Math.max(0, components - withHash));
        out.put("coveragePercent", coverage);
        out.put("minCoveragePercent", minCoveragePercent);
        out.put("missingSamples", missing);
        out.put("perSbom", perSbom);
        out.put("wave", 353);
        out.put("cue", CUE);
        out.put("euArticleTags", List.of("CRA-Art20"));
        return out;
    }

    private static boolean hasHash(JsonNode comp) {
        if (comp.has("hashes") && comp.get("hashes").isArray() && !comp.get("hashes").isEmpty()) {
            return true;
        }
        if (comp.hasNonNull("sha256") || comp.hasNonNull("sha1") || comp.hasNonNull("md5")) return true;
        String purl = comp.path("purl").asText("");
        return purl.toLowerCase(Locale.ROOT).contains("checksum=");
    }

    private static int intOr(Map<String, Object> body, String key, int def) {
        if (body == null || body.get(key) == null) return def;
        try {
            return Integer.parseInt(String.valueOf(body.get(key)));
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
