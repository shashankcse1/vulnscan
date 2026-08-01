package com.vulnscan.engine.cnapp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.stereotype.Service;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Wiz/Prisma-style compliance packs scored against inventory assets + findings.
 */
@Service
public class CompliancePackService {

    private final FindingRepository findingRepository;
    private final CloudAssetRepository assetRepository;
    private final ObjectMapper yaml = new ObjectMapper(new YAMLFactory());

    public CompliancePackService(FindingRepository findingRepository,
                                 CloudAssetRepository assetRepository) {
        this.findingRepository = findingRepository;
        this.assetRepository = assetRepository;
    }

    public Map<String, Object> summary() {
        List<Map<String, Object>> packs = new ArrayList<>();
        int pass = 0;
        int fail = 0;
        for (String id : List.of(
                "cis-aws-foundations", "cis-azure-foundations", "cis-gcp-foundations",
                "pci-dss-lite", "soc2-lite", "nist-csf-lite", "iso27001-lite")) {
            Map<String, Object> pack = evaluate(id);
            packs.add(pack);
            pass += ((Number) pack.getOrDefault("passed", 0)).intValue();
            fail += ((Number) pack.getOrDefault("failed", 0)).intValue();
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("frameworks", packs);
        m.put("passedControls", pass);
        m.put("failedControls", fail);
        m.put("scorePercent", pass + fail == 0 ? 100.0
                : Math.round(1000.0 * pass / (pass + fail)) / 10.0);
        m.put("evaluationMode", "inventory+findings");
        return m;
    }

    public Map<String, Object> evaluate(String packId) {
        JsonNode root = loadPack(packId);
        List<FindingEntity> findings = findingRepository.findTop200ByOrderByRiskScoreDesc();
        List<CloudAssetEntity> assets = assetRepository.findAll();
        List<Map<String, Object>> controls = new ArrayList<>();
        int passed = 0;
        int failed = 0;
        for (JsonNode c : root.path("controls")) {
            List<FindingEntity> hits = matchFindings(c.path("matchAny"), findings);
            List<CloudAssetEntity> assetHits = matchAssets(c.path("assetMatchAny"), assets);
            boolean fail = !hits.isEmpty() || !assetHits.isEmpty();
            if (fail) failed++;
            else passed++;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", c.path("id").asText());
            row.put("title", c.path("title").asText());
            row.put("severity", c.path("severity").asText("MEDIUM"));
            row.put("status", fail ? "FAIL" : "PASS");
            row.put("evidenceCount", hits.size() + assetHits.size());
            row.put("evidenceSource", !assetHits.isEmpty() ? "inventory" : (!hits.isEmpty() ? "findings" : "none"));
            List<Map<String, Object>> evidence = new ArrayList<>();
            for (CloudAssetEntity a : assetHits.stream().limit(5).toList()) {
                evidence.add(Map.of(
                        "kind", "asset",
                        "title", (a.getAssetType() == null ? "asset" : a.getAssetType()) + ": " + a.getName(),
                        "severity", a.isPublicExposure() ? "HIGH" : "MEDIUM",
                        "location", a.getExternalId() == null ? "" : a.getExternalId()
                ));
            }
            for (FindingEntity f : hits.stream().limit(5).toList()) {
                Map<String, Object> ev = new LinkedHashMap<>();
                ev.put("kind", "finding");
                ev.put("title", f.getTitle() == null ? "" : f.getTitle());
                ev.put("severity", f.getSeverity() == null ? "" : f.getSeverity().name());
                ev.put("location", f.getLocation() == null ? "" : f.getLocation());
                ev.put("findingId", f.getId() == null ? null : f.getId().toString());
                ev.put("scanJobId", f.getScanJob() == null ? null : f.getScanJob().getId().toString());
                evidence.add(ev);
            }
            row.put("evidence", evidence);
            controls.add(row);
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", root.path("id").asText(packId));
        m.put("name", root.path("name").asText(packId));
        m.put("framework", root.path("framework").asText("CIS"));
        m.put("version", root.path("version").asText(""));
        m.put("passed", passed);
        m.put("failed", failed);
        m.put("scorePercent", passed + failed == 0 ? 100.0
                : Math.round(1000.0 * passed / (passed + failed)) / 10.0);
        m.put("assetsEvaluated", assets.size());
        m.put("controls", controls);
        return m;
    }

    private List<FindingEntity> matchFindings(JsonNode matchAny, List<FindingEntity> findings) {
        List<FindingEntity> hits = new ArrayList<>();
        if (!matchAny.isArray()) return hits;
        for (FindingEntity f : findings) {
            for (JsonNode rule : matchAny) {
                if (matchesFinding(rule, f)) {
                    hits.add(f);
                    break;
                }
            }
        }
        return hits;
    }

    private List<CloudAssetEntity> matchAssets(JsonNode assetMatchAny, List<CloudAssetEntity> assets) {
        List<CloudAssetEntity> hits = new ArrayList<>();
        if (!assetMatchAny.isArray()) return hits;
        for (CloudAssetEntity a : assets) {
            for (JsonNode rule : assetMatchAny) {
                if (matchesAsset(rule, a)) {
                    hits.add(a);
                    break;
                }
            }
        }
        return hits;
    }

    private boolean matchesFinding(JsonNode rule, FindingEntity f) {
        if (rule.has("titleContains")) {
            String needle = rule.path("titleContains").asText("").toLowerCase(Locale.ROOT);
            String title = f.getTitle() == null ? "" : f.getTitle().toLowerCase(Locale.ROOT);
            if (!needle.isBlank() && title.contains(needle)) return true;
        }
        if (rule.has("subCategory")) {
            String want = rule.path("subCategory").asText("");
            if (!want.isBlank() && want.equalsIgnoreCase(f.getSubCategory())) return true;
            if (f.getSubCategory() != null
                    && f.getSubCategory().toUpperCase(Locale.ROOT).contains(want.toUpperCase(Locale.ROOT))) {
                return true;
            }
        }
        if (rule.has("complianceTag")) {
            String tag = rule.path("complianceTag").asText("");
            String tags = f.getComplianceTags() == null ? "" : f.getComplianceTags();
            if (!tag.isBlank() && tags.contains(tag)) return true;
        }
        return false;
    }

    private boolean matchesAsset(JsonNode rule, CloudAssetEntity a) {
        if (rule.has("provider")) {
            String want = rule.path("provider").asText("");
            if (!want.isBlank() && (a.getProvider() == null
                    || !want.equalsIgnoreCase(a.getProvider()))) {
                return false;
            }
        }
        if (rule.has("assetType")) {
            String want = rule.path("assetType").asText("").toLowerCase(Locale.ROOT);
            String type = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
            if (!want.isBlank() && !type.contains(want)) return false;
        }
        if (rule.has("publicExposure") && rule.path("publicExposure").asBoolean() && !a.isPublicExposure()) {
            return false;
        }
        if (rule.has("metadataContains")) {
            String needle = rule.path("metadataContains").asText("").toLowerCase(Locale.ROOT);
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
            if (!needle.isBlank() && !meta.contains(needle)) return false;
        }
        // At least one positive predicate beyond provider must match intent
        return rule.has("assetType") || rule.has("publicExposure") || rule.has("metadataContains");
    }

    private JsonNode loadPack(String packId) {
        try {
            PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();
            Resource[] resources = resolver.getResources("classpath:compliance/" + packId + ".yaml");
            if (resources.length == 0) throw new IllegalArgumentException("Unknown compliance pack: " + packId);
            try (InputStream in = resources[0].getInputStream()) {
                return yaml.readTree(in);
            }
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Failed to load compliance pack " + packId + ": " + e.getMessage());
        }
    }
}
