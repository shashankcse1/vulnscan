package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAlertEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAlertRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.runtime.RuntimeIngestService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Cloud Detection & Response (CDR) lite — rule hits over inventory graph + EDR alerts +
 * Falco/osquery cues. Wiz CDR / Falcon detection style control-plane, not a SIEM/SOAR.
 */
@Service
public class CloudDetectionService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final EdrAlertRepository alertRepository;
    private final RuntimeIngestService runtimeIngestService;

    public CloudDetectionService(CloudAssetRepository assetRepository,
                                 CloudAssetEdgeRepository edgeRepository,
                                 EdrAlertRepository alertRepository,
                                 RuntimeIngestService runtimeIngestService) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.alertRepository = alertRepository;
        this.runtimeIngestService = runtimeIngestService;
    }

    public Map<String, Object> detections(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        List<CloudAssetEntity> assets = tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        for (CloudAssetEntity a : assets) byId.put(a.getId(), a);

        List<Map<String, Object>> detections = new ArrayList<>();

        // Rule: public compute with admin port open
        Map<UUID, List<String>> opens = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (!rel.startsWith("opens:")) continue;
            opens.computeIfAbsent(e.getToAssetId(), k -> new ArrayList<>()).add(rel);
            opens.computeIfAbsent(e.getFromAssetId(), k -> new ArrayList<>()).add(rel);
        }
        for (CloudAssetEntity a : assets) {
            if (!a.isPublicExposure()) continue;
            List<String> ports = opens.getOrDefault(a.getId(), List.of());
            boolean admin = ports.stream().anyMatch(p ->
                    p.contains("/22") || p.contains("/3389") || p.contains("/445"));
            if (admin) {
                detections.add(det("CDR-PUBLIC-ADMIN-PORT", "CRITICAL", a.getName(),
                        "Public asset exposes admin port", ports, a.getId().toString()));
            }
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
            if (meta.contains("\"imdsv2\":\"optional\"") || meta.contains("\"httptokens\":\"optional\"")) {
                detections.add(det("CDR-IMDS-OPTIONAL", "HIGH", a.getName(),
                        "Instance metadata service allows IMDSv1", List.of("imds"), a.getId().toString()));
            }
        }

        // Rule: wildcard trust / admin-of from public identity
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            CloudAssetEntity from = byId.get(e.getFromAssetId());
            CloudAssetEntity to = byId.get(e.getToAssetId());
            if (from == null || to == null) continue;
            if (rel.contains("admin-of") && from.isPublicExposure()) {
                detections.add(det("CDR-PUBLIC-ADMIN", "CRITICAL", from.getName(),
                        "Public principal has admin-of edge to " + to.getName(),
                        List.of(rel), from.getId().toString()));
            }
            if (rel.contains("can-access") && (rel.contains("*") || metaWildcard(from))) {
                detections.add(det("CDR-WILDCARD-ACCESS", "HIGH", from.getName(),
                        "Wildcard / broad can-access entitlement", List.of(rel), from.getId().toString()));
            }
        }

        // EDR alerts as detection cues
        for (EdrAlertEntity alert : alertRepository.findTop100ByOrderByCreatedAtDesc()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ruleId", "EDR-ALERT");
            row.put("severity", alert.getSeverity() == null ? "MEDIUM" : alert.getSeverity());
            row.put("asset", alert.getHostname() == null ? alert.getExternalId() : alert.getHostname());
            row.put("title", alert.getTitle() == null ? "EDR alert" : alert.getTitle());
            row.put("evidence", List.of(alert.getProvider() == null ? "edr" : alert.getProvider()));
            row.put("assetId", alert.getId().toString());
            row.put("source", "EDR");
            detections.add(row);
        }

        // Runtime Falco/osquery cues
        try {
            for (Map<String, Object> cue : runtimeIngestService.issueCues(15)) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("ruleId", "RUNTIME-CUE");
                row.put("severity", String.valueOf(cue.getOrDefault("severity", "HIGH")));
                row.put("asset", String.valueOf(cue.getOrDefault("hostname",
                        cue.getOrDefault("asset", "runtime"))));
                row.put("title", String.valueOf(cue.getOrDefault("title",
                        cue.getOrDefault("rule", "Runtime cue"))));
                row.put("evidence", List.of(String.valueOf(cue.getOrDefault("source", "runtime"))));
                row.put("source", "RUNTIME");
                detections.add(row);
            }
        } catch (Exception ignored) {
            // runtime optional
        }

        detections.sort((a, b) -> Integer.compare(sevRank(b.get("severity")), sevRank(a.get("severity"))));
        if (detections.size() > cap) detections = new ArrayList<>(detections.subList(0, cap));

        Map<String, Integer> byRule = new LinkedHashMap<>();
        for (Map<String, Object> d : detections) {
            byRule.merge(String.valueOf(d.get("ruleId")), 1, Integer::sum);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("detectionCount", detections.size());
        out.put("byRule", byRule);
        out.put("detections", detections);
        out.put("count", detections.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "CDR lite: inventory rules + EDR alerts + runtime cues (not SIEM)");
        return out;
    }

    private static Map<String, Object> det(String ruleId, String sev, String asset, String title,
                                           List<String> evidence, String assetId) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("ruleId", ruleId);
        row.put("severity", sev);
        row.put("asset", asset);
        row.put("title", title);
        row.put("evidence", evidence);
        row.put("assetId", assetId);
        row.put("source", "INVENTORY_RULE");
        return row;
    }

    private static boolean metaWildcard(CloudAssetEntity a) {
        String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson();
        return meta.contains("\"*\"") || meta.contains("Action\":\"*\"");
    }

    private static int sevRank(Object sev) {
        String s = sev == null ? "" : sev.toString().toUpperCase(Locale.ROOT);
        if (s.contains("CRIT")) return 4;
        if (s.contains("HIGH")) return 3;
        if (s.contains("MED")) return 2;
        if (s.contains("LOW")) return 1;
        return 0;
    }
}
