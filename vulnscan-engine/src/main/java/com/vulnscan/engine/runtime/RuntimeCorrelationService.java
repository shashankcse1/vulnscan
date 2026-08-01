package com.vulnscan.engine.runtime;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.engine.cnapp.AgentHostMatcher;
import com.vulnscan.engine.cnapp.AttackPathRankerService;
import com.vulnscan.engine.cnapp.PathToxicComboService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 12 — deeper Falco/osquery ↔ attack-path correlation + runtime MITRE tags
 * (Falco/Wazuh-style rule→tactic heuristics over ingested runtime assets).
 */
@Service
public class RuntimeCorrelationService {

    private final RuntimeIngestService runtimeIngestService;
    private final AttackPathRankerService attackPathRankerService;
    private final PathToxicComboService pathToxicComboService;
    private final EdrSyncedAssetRepository syncedAssetRepository;
    private final CloudAssetRepository assetRepository;

    public RuntimeCorrelationService(RuntimeIngestService runtimeIngestService,
                                     AttackPathRankerService attackPathRankerService,
                                     PathToxicComboService pathToxicComboService,
                                     EdrSyncedAssetRepository syncedAssetRepository,
                                     CloudAssetRepository assetRepository) {
        this.runtimeIngestService = runtimeIngestService;
        this.attackPathRankerService = attackPathRankerService;
        this.pathToxicComboService = pathToxicComboService;
        this.syncedAssetRepository = syncedAssetRepository;
        this.assetRepository = assetRepository;
    }

    /** Join Falco/osquery cues to ranked attack-path hops sharing host/asset names. */
    public Map<String, Object> pathJoins(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        List<Map<String, Object>> cues = new ArrayList<>();
        cues.addAll(runtimeIngestService.issueCues(cap));
        cues.addAll(runtimeIngestService.osqueryIssueCues(cap));

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> paths = (List<Map<String, Object>>) attackPathRankerService
                .rankedPaths(cap, tenantId).getOrDefault("paths", List.of());
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> toxic = (List<Map<String, Object>>) pathToxicComboService
                .evaluateReport(tenantId).getOrDefault("toxicPaths", List.of());

        List<Map<String, Object>> joins = new ArrayList<>();
        for (Map<String, Object> cue : cues) {
            String assetId = cue.get("assetId") == null ? "" : cue.get("assetId").toString();
            String title = String.valueOf(cue.getOrDefault("title", "")).toLowerCase(Locale.ROOT);
            Map<String, Object> mitre = mitreForTitle(title);
            for (Map<String, Object> p : paths) {
                if (!pathMentions(p, assetId, title)) continue;
                Map<String, Object> row = new LinkedHashMap<>(cue);
                row.put("joinKind", "ATTACK_PATH");
                row.put("pathScore", p.get("score"));
                row.put("path", p.get("path"));
                row.put("pathSeverity", p.get("severity"));
                row.put("mitreTactic", mitre.get("tactic"));
                row.put("mitreTechnique", mitre.get("technique"));
                row.put("category", "RUNTIME_PATH");
                joins.add(row);
                if (joins.size() >= cap) break;
            }
            if (joins.size() >= cap) break;
            for (Map<String, Object> t : toxic) {
                if (!pathMentions(t, assetId, title)) continue;
                Map<String, Object> row = new LinkedHashMap<>(cue);
                row.put("joinKind", "TOXIC_PATH");
                row.put("path", t.get("path"));
                row.put("pathSeverity", t.get("severity"));
                row.put("mitreTactic", mitre.get("tactic"));
                row.put("mitreTechnique", mitre.get("technique"));
                row.put("category", "RUNTIME_TOXIC");
                joins.add(row);
                if (joins.size() >= cap) break;
            }
            if (joins.size() >= cap) break;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("joins", joins);
        out.put("count", joins.size());
        out.put("cueCount", cues.size());
        out.put("pathCount", paths.size());
        out.put("toxicCount", toxic.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "Wave 12 Falco/osquery ↔ attack-path/toxic join — not Falcon sensor correlation");
        return out;
    }

    /** Runtime MITRE tags over ingested Falco/osquery assets. */
    public Map<String, Object> mitreTags(int limit) {
        int cap = Math.max(1, Math.min(limit, 100));
        Map<String, Integer> byTactic = new LinkedHashMap<>();
        List<Map<String, Object>> items = new ArrayList<>();
        for (EdrSyncedAssetEntity a : syncedAssetRepository.findByKindOrderByNameAsc("falco")) {
            if (items.size() >= cap) break;
            Map<String, Object> m = mitreForTitle(a.getName() == null ? "" : a.getName());
            String tactic = String.valueOf(m.get("tactic"));
            byTactic.merge(tactic, 1, Integer::sum);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("source", "falco");
            row.put("name", a.getName());
            row.put("status", a.getStatus());
            row.put("mitreTactic", tactic);
            row.put("mitreTechnique", m.get("technique"));
            items.add(row);
        }
        for (EdrSyncedAssetEntity a : syncedAssetRepository.findByKindOrderByNameAsc("osquery")) {
            if (items.size() >= cap) break;
            Map<String, Object> m = mitreForTitle(a.getName() == null ? "" : a.getName());
            if ("TA0000".equals(m.get("tactic")) || "Unknown".equals(m.get("tactic"))) {
                m = Map.of("tactic", "Discovery", "technique", "T1046");
            }
            String tactic = String.valueOf(m.get("tactic"));
            byTactic.merge(tactic, 1, Integer::sum);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("source", "osquery");
            row.put("name", a.getName());
            row.put("status", a.getStatus());
            row.put("mitreTactic", tactic);
            row.put("mitreTechnique", m.get("technique"));
            items.add(row);
        }
        // Enrich Falco cues with MITRE for Issues consumers
        for (Map<String, Object> cue : runtimeIngestService.issueCues(Math.min(20, cap))) {
            Map<String, Object> m = mitreForTitle(String.valueOf(cue.getOrDefault("title", "")));
            cue.put("mitreTactic", m.get("tactic"));
            cue.put("mitreTechnique", m.get("technique"));
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("byTactic", byTactic);
        out.put("items", items);
        out.put("count", items.size());
        out.put("publicComputeHosts", publicComputeCount());
        out.put("cue", "Runtime MITRE tags from Falco/osquery rule-name heuristics");
        return out;
    }

    /** osquery sensitive listener × public toxic (explicit Wave 12 rollup). */
    public Map<String, Object> osqueryPublicToxic(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 40));
        List<Map<String, Object>> cues = runtimeIngestService.osqueryIssueCues(cap);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> toxic = (List<Map<String, Object>>) pathToxicComboService
                .evaluateReport(tenantId).getOrDefault("toxicPaths", List.of());
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Map<String, Object> cue : cues) {
            String assetId = cue.get("assetId") == null ? "" : cue.get("assetId").toString();
            String title = String.valueOf(cue.getOrDefault("title", "")).toLowerCase(Locale.ROOT);
            boolean onToxic = toxic.stream().anyMatch(t -> pathMentions(t, assetId, title));
            if (!onToxic && cue.get("assetId") == null) continue;
            Map<String, Object> row = new LinkedHashMap<>(cue);
            row.put("onToxicPath", onToxic);
            row.put("mitreTactic", "Discovery");
            row.put("mitreTechnique", "T1046");
            row.put("category", "OSQUERY_PUBLIC_TOXIC");
            rows.add(row);
            if (rows.size() >= cap) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("items", rows);
        out.put("count", rows.size());
        out.put("cue", "osquery listener × public/toxic path join");
        return out;
    }

    static Map<String, Object> mitreForTitle(String title) {
        String t = title == null ? "" : title.toLowerCase(Locale.ROOT);
        if (t.contains("credential") || t.contains("password") || t.contains("dump")) {
            return Map.of("tactic", "Credential Access", "technique", "T1003");
        }
        if (t.contains("crypto") || t.contains("miner") || t.contains("execve") || t.contains("shell")) {
            return Map.of("tactic", "Execution", "technique", "T1059");
        }
        if (t.contains("write below") || t.contains("binary") || t.contains("modify")) {
            return Map.of("tactic", "Persistence", "technique", "T1543");
        }
        if (t.contains("outbound") || t.contains("exfil") || t.contains("dns")) {
            return Map.of("tactic", "Exfiltration", "technique", "T1048");
        }
        if (t.contains("listen") || t.contains("port") || t.contains("socket")) {
            return Map.of("tactic", "Discovery", "technique", "T1046");
        }
        if (t.contains("lateral") || t.contains("ssh") || t.contains("rdp")) {
            return Map.of("tactic", "Lateral Movement", "technique", "T1021");
        }
        if (t.contains("priv") || t.contains("setuid") || t.contains("sudo")) {
            return Map.of("tactic", "Privilege Escalation", "technique", "T1548");
        }
        return Map.of("tactic", "Defense Evasion", "technique", "T1562");
    }

    private static boolean pathMentions(Map<String, Object> path, String assetId, String titleLower) {
        if (assetId != null && !assetId.isBlank()) {
            Object root = path.get("rootAssetId");
            if (assetId.equals(String.valueOf(root))) return true;
            Object assetIdField = path.get("assetId");
            if (assetId.equals(String.valueOf(assetIdField))) return true;
        }
        Object p = path.get("path");
        if (p instanceof List<?> list) {
            for (Object hop : list) {
                String h = String.valueOf(hop).toLowerCase(Locale.ROOT);
                if (!titleLower.isBlank() && (titleLower.contains(h) || h.contains(titleLower.replace("runtime (falco): ", "").replace("public compute + falco alert: ", "")))) {
                    return true;
                }
            }
        }
        String blob = String.valueOf(path.getOrDefault("title", "")).toLowerCase(Locale.ROOT)
                + " " + String.valueOf(path.getOrDefault("rationale", "")).toLowerCase(Locale.ROOT);
        return !titleLower.isBlank() && blob.contains(titleLower.substring(0, Math.min(12, titleLower.length())));
    }

    private int publicComputeCount() {
        int n = 0;
        for (CloudAssetEntity a : assetRepository.findAll()) {
            if (a.isPublicExposure() && AgentHostMatcher.isCompute(a.getAssetType())) n++;
        }
        return n;
    }
}
