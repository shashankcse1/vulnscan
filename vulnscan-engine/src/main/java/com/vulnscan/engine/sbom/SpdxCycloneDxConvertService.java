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
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 358 — SPDX ↔ CycloneDX convert lite.
 * Bidirectional JSON convert for stored or inline BOMs — not full SPDX tooling / not DT SaaS.
 */
@Service
public class SpdxCycloneDxConvertService {

    public static final String CUE =
            "SPDX↔CycloneDX convert lite — structural JSON convert; not full SPDX tooling / not DT SaaS";

    private final SbomRepository sbomRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public SpdxCycloneDxConvertService(SbomRepository sbomRepository, AuditService auditService) {
        this.sbomRepository = sbomRepository;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> convert(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean persist = body != null && Boolean.parseBoolean(String.valueOf(body.get("persist")));
        UUID sbomId = parseUuid(body == null ? null : body.get("sbomId"));
        String direction = body == null || body.get("direction") == null ? "auto"
                : String.valueOf(body.get("direction")).trim().toLowerCase(Locale.ROOT);

        String content;
        String sourceFormat;
        if (sbomId != null) {
            SbomEntity s = sbomRepository.findById(sbomId)
                    .orElseThrow(() -> new IllegalArgumentException("SBOM not found"));
            content = s.getContent();
            sourceFormat = s.getFormat() == null ? detect(content) : s.getFormat();
        } else if (body != null && body.get("content") != null) {
            content = String.valueOf(body.get("content"));
            sourceFormat = detect(content);
        } else {
            throw new IllegalArgumentException("sbomId or content is required");
        }

        String target;
        String converted;
        try {
            if ("spdx-to-cdx".equals(direction) || ("auto".equals(direction) && isSpdx(sourceFormat, content))) {
                target = "CycloneDX";
                converted = spdxToCdx(content);
            } else if ("cdx-to-spdx".equals(direction) || ("auto".equals(direction) && isCdx(sourceFormat, content))) {
                target = "SPDX";
                converted = cdxToSpdx(content);
            } else if (isSpdx(sourceFormat, content)) {
                target = "CycloneDX";
                converted = spdxToCdx(content);
            } else {
                target = "SPDX";
                converted = cdxToSpdx(content);
            }
        } catch (Exception e) {
            throw new IllegalArgumentException("Convert failed: " + e.getMessage(), e);
        }

        UUID newId = null;
        if (!dryRun && persist && sbomId != null) {
            SbomEntity src = sbomRepository.findById(sbomId).orElseThrow();
            SbomEntity n = new SbomEntity();
            n.setId(UUID.randomUUID());
            n.setTarget(src.getTarget() + "-converted");
            n.setFormat(target);
            n.setContent(converted);
            n.setApplicationId(src.getApplicationId());
            n.setProjectVersion(src.getProjectVersion());
            n.setCreatedAt(Instant.now());
            sbomRepository.save(n);
            newId = n.getId();
            auditService.record("SBOM_FORMAT_CONVERT", actor, "Sbom", n.getId().toString(),
                    sourceFormat + "→" + target, tenantId);
        } else if (!dryRun) {
            auditService.record("SBOM_FORMAT_CONVERT", actor, "Sbom",
                    sbomId == null ? "inline" : sbomId.toString(),
                    sourceFormat + "→" + target, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sourceFormat", sourceFormat);
        out.put("targetFormat", target);
        out.put("sourceSbomId", sbomId == null ? null : sbomId.toString());
        out.put("persistedSbomId", newId == null ? null : newId.toString());
        out.put("componentCount", countComponents(converted, target));
        String preview = converted.length() > 1500 ? converted.substring(0, 1500) + "…" : converted;
        out.put("documentPreview", preview);
        out.put("wave", 358);
        out.put("cue", CUE);
        out.put("euArticleTags", java.util.List.of("CRA-Art20"));
        return out;
    }

    private String cdxToSpdx(String cdx) throws Exception {
        JsonNode root = mapper.readTree(cdx);
        ObjectNode spdx = mapper.createObjectNode();
        spdx.put("spdxVersion", "SPDX-2.3");
        spdx.put("dataLicense", "CC0-1.0");
        spdx.put("SPDXID", "SPDXRef-DOCUMENT");
        spdx.put("name", root.path("metadata").path("component").path("name").asText("vulnscan-converted"));
        spdx.put("documentNamespace", "https://vulnscan.local/spdx/converted/" + UUID.randomUUID());
        ObjectNode creation = spdx.putObject("creationInfo");
        creation.put("created", Instant.now().toString());
        creation.putArray("creators").add("Tool: VulnScan-358");
        ArrayNode packages = spdx.putArray("packages");
        if (root.has("components") && root.get("components").isArray()) {
            int i = 0;
            for (JsonNode c : root.get("components")) {
                ObjectNode pkg = packages.addObject();
                pkg.put("SPDXID", "SPDXRef-Package-" + (++i));
                pkg.put("name", c.path("name").asText("unknown"));
                pkg.put("versionInfo", c.path("version").asText(""));
                pkg.put("downloadLocation", "NOASSERTION");
                pkg.put("filesAnalyzed", false);
                if (c.hasNonNull("purl")) {
                    ArrayNode refs = pkg.putArray("externalRefs");
                    ObjectNode ref = refs.addObject();
                    ref.put("referenceCategory", "PACKAGE-MANAGER");
                    ref.put("referenceType", "purl");
                    ref.put("referenceLocator", c.get("purl").asText());
                }
            }
        }
        return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(spdx);
    }

    private String spdxToCdx(String spdx) throws Exception {
        JsonNode root = mapper.readTree(spdx);
        ObjectNode cdx = mapper.createObjectNode();
        cdx.put("bomFormat", "CycloneDX");
        cdx.put("specVersion", "1.5");
        cdx.put("version", 1);
        cdx.put("serialNumber", "urn:uuid:" + UUID.randomUUID());
        ObjectNode meta = cdx.putObject("metadata");
        meta.put("timestamp", Instant.now().toString());
        ObjectNode tools = meta.putObject("tools");
        ArrayNode toolComps = tools.putArray("components");
        ObjectNode tool = toolComps.addObject();
        tool.put("type", "application");
        tool.put("name", "VulnScan");
        tool.put("version", "0.1.0");
        ArrayNode components = cdx.putArray("components");
        JsonNode packages = root.has("packages") ? root.get("packages") : mapper.createArrayNode();
        if (packages.isArray()) {
            for (JsonNode p : packages) {
                ObjectNode c = components.addObject();
                c.put("type", "library");
                c.put("name", p.path("name").asText("unknown"));
                c.put("version", p.path("versionInfo").asText(p.path("version").asText("")));
                if (p.has("externalRefs") && p.get("externalRefs").isArray()) {
                    for (JsonNode ref : p.get("externalRefs")) {
                        if ("purl".equalsIgnoreCase(ref.path("referenceType").asText())) {
                            c.put("purl", ref.path("referenceLocator").asText());
                        }
                    }
                }
            }
        }
        return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(cdx);
    }

    private int countComponents(String json, String format) {
        try {
            JsonNode root = mapper.readTree(json);
            if ("SPDX".equalsIgnoreCase(format) && root.has("packages")) {
                return root.get("packages").size();
            }
            if (root.has("components")) return root.get("components").size();
        } catch (Exception ignored) {
        }
        return 0;
    }

    private static boolean isSpdx(String format, String content) {
        if (format != null && format.toUpperCase(Locale.ROOT).contains("SPDX")) return true;
        String lower = content == null ? "" : content.toLowerCase(Locale.ROOT);
        return lower.contains("spdxversion") || lower.contains("\"spdxid\"");
    }

    private static boolean isCdx(String format, String content) {
        if (format != null && format.toUpperCase(Locale.ROOT).contains("CYCLONE")) return true;
        String lower = content == null ? "" : content.toLowerCase(Locale.ROOT);
        return lower.contains("bomformat") || lower.contains("cyclonedx");
    }

    private static String detect(String content) {
        return isSpdx(null, content) ? "SPDX" : "CycloneDX";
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
