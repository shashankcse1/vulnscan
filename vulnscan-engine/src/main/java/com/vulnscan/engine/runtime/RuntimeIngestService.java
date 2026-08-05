package com.vulnscan.engine.runtime;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.cnapp.AgentHostMatcher;
import com.vulnscan.engine.cnapp.AttackPathRankerService;
import com.vulnscan.engine.external.FalcoCatalogSyncService;
import com.vulnscan.engine.external.OsqueryCatalogSyncService;
import com.vulnscan.engine.external.WazuhCatalogSyncService;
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
 * Falcon-like runtime posture via open-source feeds: Falco alerts + osquery + Wazuh.
 * Does not replace CrowdStrike agents — ingest operator-exported JSON.
 */
@Service
public class RuntimeIngestService {

    private final EdrSyncedAssetRepository syncedAssetRepository;
    private final CloudAssetRepository assetRepository;
    private final AuditService auditService;
    private final FalcoCatalogSyncService falcoCatalogSync;
    private final OsqueryCatalogSyncService osqueryCatalogSync;
    private final WazuhCatalogSyncService wazuhCatalogSync;
    private final ObjectMapper mapper = new ObjectMapper();

    public RuntimeIngestService(EdrSyncedAssetRepository syncedAssetRepository,
                                CloudAssetRepository assetRepository,
                                AuditService auditService,
                                FalcoCatalogSyncService falcoCatalogSync,
                                OsqueryCatalogSyncService osqueryCatalogSync,
                                WazuhCatalogSyncService wazuhCatalogSync) {
        this.syncedAssetRepository = syncedAssetRepository;
        this.assetRepository = assetRepository;
        this.auditService = auditService;
        this.falcoCatalogSync = falcoCatalogSync;
        this.osqueryCatalogSync = osqueryCatalogSync;
        this.wazuhCatalogSync = wazuhCatalogSync;
    }

    @Transactional
    public Map<String, Object> ingestFalco(Object body) {
        List<JsonNode> events = flattenEvents(body, "events", "alerts");
        int n = 0;
        int critical = 0;
        int correlated = 0;
        int catalogHits = 0;
        for (JsonNode e : events) {
            if (n >= 200) break;
            String rule = text(e, "rule", text(e, "output_fields.rule", "falco-rule"));
            String priority = text(e, "priority", text(e, "priority", "Warning"));
            String host = text(e, "hostname", text(e, "output_fields.hostname",
                    text(e, "output_fields.proc.aname", "unknown-host")));
            String output = text(e, "output", e.toString());
            String id = text(e, "uuid", text(e, "time", rule + "|" + host + "|" + n));
            // Wave 116 — enrich priority from local falco_rule_cache when present
            Map<String, Object> lookup = falcoCatalogSync.lookup(rule, null);
            if (Boolean.TRUE.equals(lookup.get("found"))) {
                catalogHits++;
                Object items = lookup.get("items");
                if (items instanceof List<?> list && !list.isEmpty() && list.get(0) instanceof Map<?, ?> row) {
                    Object sev = row.get("severity");
                    if (sev != null && !String.valueOf(sev).isBlank()) {
                        priority = String.valueOf(sev);
                    }
                    Object mitre = row.get("mitre");
                    if (mitre != null && !String.valueOf(mitre).isBlank()) {
                        output = "[MITRE " + mitre + "] " + output;
                    }
                }
            }
            String status = mapPriority(priority);
            if ("critical".equals(status) || "high".equals(status)) critical++;
            upsert("falco", id, rule + " @ " + host, status, output.isBlank() ? e.toString() : output);
            if (correlateHost(host)) correlated++;
            n++;
        }
        auditService.record("RUNTIME_FALCO_INGEST", "api", "Falco", "batch", "count=" + n);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ingested", n);
        out.put("criticalOrHigh", critical);
        out.put("correlatedHosts", correlated);
        out.put("catalogHits", catalogHits);
        out.put("cue", "open-source Falco feed — catalog-enriched (Wave 116); not Falco Cloud / Sysdig Secure SaaS");
        return out;
    }

    @Transactional
    public Map<String, Object> ingestOsquery(Object body) {
        List<JsonNode> rows = flattenEvents(body, "rows", "results", "data");
        // Also accept { "name": "...", "columns": {...} } scheduled query packs
        if (rows.isEmpty() && body instanceof Map<?, ?> m && m.containsKey("name")) {
            try {
                rows = List.of(mapper.valueToTree(body));
            } catch (Exception ignored) {
            }
        }
        int n = 0;
        int listening = 0;
        int correlated = 0;
        int catalogHits = 0;
        for (JsonNode r : rows) {
            if (n >= 300) break;
            JsonNode cols = r.path("columns").isMissingNode() ? r : r.path("columns");
            String host = text(cols, "hostname", text(r, "hostname", text(cols, "host", "osquery-host")));
            String name = text(r, "name", text(cols, "name", "osquery"));
            String port = text(cols, "port", text(cols, "local_port", ""));
            String process = text(cols, "name", text(cols, "path", text(cols, "cmdline", "")));
            boolean pubListen = !port.isBlank() && !"22".equals(port) && isSensitivePort(port);
            if (pubListen) listening++;
            String id = host + "|" + name + "|" + port + "|" + process;
            String status = pubListen ? "warn" : "ok";
            Map<String, Object> meta = new LinkedHashMap<>();
            meta.put("hostname", host);
            meta.put("query", name);
            meta.put("port", port);
            meta.put("process", process);
            // Wave 117 — enrich from local osquery_query_cache when query name matches
            Map<String, Object> lookup = osqueryCatalogSync.lookup(name, null);
            if (Boolean.TRUE.equals(lookup.get("found"))) {
                catalogHits++;
                Object items = lookup.get("items");
                if (items instanceof List<?> list && !list.isEmpty() && list.get(0) instanceof Map<?, ?> row) {
                    Object sev = row.get("severity");
                    if (sev != null && !String.valueOf(sev).isBlank()) {
                        String s = String.valueOf(sev).toUpperCase(Locale.ROOT);
                        meta.put("catalogSeverity", s);
                        if (("CRITICAL".equals(s) || "HIGH".equals(s)) && !pubListen) {
                            status = "warn";
                        }
                    }
                    Object platform = row.get("platform");
                    if (platform != null && !String.valueOf(platform).isBlank()) {
                        meta.put("catalogPlatform", platform);
                    }
                    Object title = row.get("title");
                    if (title != null && !String.valueOf(title).isBlank()) {
                        meta.put("catalogTitle", title);
                    }
                }
            }
            meta.put("raw", r.toString());
            try {
                upsert("osquery", id, host + (port.isBlank() ? "" : " :" + port), status,
                        mapper.writeValueAsString(meta));
            } catch (Exception e) {
                upsert("osquery", id, host, status, r.toString());
            }
            if (correlateHost(host)) correlated++;
            n++;
        }
        auditService.record("RUNTIME_OSQUERY_INGEST", "api", "osquery", "batch", "count=" + n);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ingested", n);
        out.put("sensitiveListeners", listening);
        out.put("correlatedHosts", correlated);
        out.put("catalogHits", catalogHits);
        out.put("cue", "open-source osquery export — catalog-enriched (Wave 117); not Fleet / Kolide SaaS");
        return out;
    }

    /** Wave 119 — Wazuh alert ingest with rule-cache enrichment (not Wazuh Cloud SaaS). */
    @Transactional
    public Map<String, Object> ingestWazuh(Object body) {
        List<JsonNode> events = flattenEvents(body, "alerts", "events", "data");
        int n = 0;
        int critical = 0;
        int correlated = 0;
        int catalogHits = 0;
        for (JsonNode e : events) {
            if (n >= 200) break;
            JsonNode ruleNode = e.path("rule");
            String ruleId = text(ruleNode, "id", text(e, "rule.id", text(e, "ruleId", "wazuh-rule")));
            String ruleDesc = text(ruleNode, "description", text(e, "rule.description", ruleId));
            String level = text(ruleNode, "level", text(e, "rule.level", text(e, "level", "7")));
            String host = text(e, "agent.name", text(e, "hostname", text(e.path("agent"), "name", "wazuh-host")));
            String fullLog = text(e, "full_log", text(e, "data", e.toString()));
            String id = text(e, "id", text(e, "timestamp", ruleId + "|" + host + "|" + n));
            String priority = mapWazuhLevel(level);
            Map<String, Object> lookup = wazuhCatalogSync.lookup(ruleId, null);
            if (Boolean.TRUE.equals(lookup.get("found"))) {
                catalogHits++;
                Object items = lookup.get("items");
                if (items instanceof List<?> list && !list.isEmpty() && list.get(0) instanceof Map<?, ?> row) {
                    Object sev = row.get("severity");
                    if (sev != null && !String.valueOf(sev).isBlank()) {
                        priority = String.valueOf(sev);
                    }
                    Object mitre = row.get("mitre");
                    if (mitre != null && !String.valueOf(mitre).isBlank()) {
                        fullLog = "[MITRE " + mitre + "] " + fullLog;
                    }
                    Object title = row.get("title");
                    if (title != null && !String.valueOf(title).isBlank()) {
                        ruleDesc = String.valueOf(title);
                    }
                }
            }
            String status = mapPriority(priority);
            if ("critical".equals(status) || "high".equals(status)) critical++;
            upsert("wazuh", id, ruleId + " " + ruleDesc + " @ " + host, status,
                    fullLog.isBlank() ? e.toString() : fullLog);
            if (correlateHost(host)) correlated++;
            n++;
        }
        auditService.record("RUNTIME_WAZUH_INGEST", "api", "Wazuh", "batch", "count=" + n);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ingested", n);
        out.put("criticalOrHigh", critical);
        out.put("correlatedHosts", correlated);
        out.put("catalogHits", catalogHits);
        out.put("cue", "open-source Wazuh alert feed — catalog-enriched (Wave 119); not Wazuh Cloud / SIEM SaaS");
        return out;
    }

    private static String mapWazuhLevel(String level) {
        try {
            int lv = Integer.parseInt(level == null ? "0" : level.trim());
            if (lv >= 12) return "CRITICAL";
            if (lv >= 10) return "HIGH";
            if (lv >= 7) return "MEDIUM";
            return "LOW";
        } catch (NumberFormatException e) {
            return mapPriority(level);
        }
    }

    public Map<String, Object> summary() {
        long falco = syncedAssetRepository.countByKind("falco");
        long osquery = syncedAssetRepository.countByKind("osquery");
        long wazuh = syncedAssetRepository.countByKind("wazuh");
        long falcoCrit = syncedAssetRepository.findByKindOrderByNameAsc("falco").stream()
                .filter(a -> "critical".equalsIgnoreCase(a.getStatus()) || "high".equalsIgnoreCase(a.getStatus()))
                .count();
        long osqueryWarn = syncedAssetRepository.findByKindOrderByNameAsc("osquery").stream()
                .filter(a -> "warn".equalsIgnoreCase(a.getStatus()))
                .count();
        long wazuhCrit = syncedAssetRepository.findByKindOrderByNameAsc("wazuh").stream()
                .filter(a -> "critical".equalsIgnoreCase(a.getStatus()) || "high".equalsIgnoreCase(a.getStatus()))
                .count();
        List<Map<String, Object>> recentFalco = new ArrayList<>();
        for (EdrSyncedAssetEntity a : syncedAssetRepository.findByKindOrderByNameAsc("falco")) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", a.getName());
            row.put("status", a.getStatus());
            row.put("externalId", a.getExternalId());
            recentFalco.add(row);
            if (recentFalco.size() >= 25) break;
        }
        List<Map<String, Object>> recentOsquery = new ArrayList<>();
        for (EdrSyncedAssetEntity a : syncedAssetRepository.findByKindOrderByNameAsc("osquery")) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", a.getName());
            row.put("status", a.getStatus());
            row.put("externalId", a.getExternalId());
            recentOsquery.add(row);
            if (recentOsquery.size() >= 25) break;
        }
        List<Map<String, Object>> recentWazuh = new ArrayList<>();
        for (EdrSyncedAssetEntity a : syncedAssetRepository.findByKindOrderByNameAsc("wazuh")) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", a.getName());
            row.put("status", a.getStatus());
            row.put("externalId", a.getExternalId());
            recentWazuh.add(row);
            if (recentWazuh.size() >= 25) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("falcoEvents", falco);
        out.put("falcoCriticalOrHigh", falcoCrit);
        out.put("osqueryRows", osquery);
        out.put("osquerySensitiveListeners", osqueryWarn);
        out.put("wazuhAlerts", wazuh);
        out.put("wazuhCriticalOrHigh", wazuhCrit);
        out.put("recentFalco", recentFalco);
        out.put("recentOsquery", recentOsquery);
        out.put("recentWazuh", recentWazuh);
        out.put("issueCues", issueCues(15));
        out.put("osqueryIssueCues", osqueryIssueCues(15));
        out.put("wazuhIssueCues", wazuhIssueCues(15));
        out.put("cue", "Falco + osquery + Wazuh open-source runtime ingest");
        return out;
    }

    /** Issues-queue cues: high Wazuh alerts on hosts that match public compute. */
    public List<Map<String, Object>> wazuhIssueCues(int limit) {
        int cap = Math.max(1, Math.min(limit, 40));
        List<CloudAssetEntity> assets = assetRepository.findAll();
        List<Map<String, Object>> out = new ArrayList<>();
        for (EdrSyncedAssetEntity a : syncedAssetRepository.findByKindOrderByNameAsc("wazuh")) {
            if (!("critical".equalsIgnoreCase(a.getStatus()) || "high".equalsIgnoreCase(a.getStatus()))) {
                continue;
            }
            String host = extractHost(a.getName(), a.getMetadataJson());
            CloudAssetEntity match = null;
            for (CloudAssetEntity c : assets) {
                if (!c.isPublicExposure()) continue;
                if (!AgentHostMatcher.isCompute(c.getAssetType())) continue;
                String name = c.getName() == null ? "" : c.getName().toLowerCase(Locale.ROOT);
                if (!host.isBlank() && (name.contains(host) || host.contains(name))) {
                    match = c;
                    break;
                }
            }
            Map<String, Object> issue = new LinkedHashMap<>();
            issue.put("title", "Runtime (Wazuh): " + a.getName());
            issue.put("severity", "critical".equalsIgnoreCase(a.getStatus()) ? "CRITICAL" : "HIGH");
            issue.put("category", "RUNTIME");
            issue.put("type", "WAZUH_ALERT");
            issue.put("agentCovered", true);
            issue.put("provider", "wazuh");
            if (match != null) {
                issue.put("assetId", match.getId().toString());
                issue.put("title", "Public compute + Wazuh alert: " + match.getName());
                issue.put("severity", "CRITICAL");
                List<String> owners = AttackPathRankerService.ownersFromTags(match.getTagsJson());
                issue.put("owners", owners);
                issue.put("assignee", owners.isEmpty() ? null : owners.get(0));
            }
            Map<String, Object> mitre = RuntimeCorrelationService.mitreForTitle(String.valueOf(issue.get("title")));
            issue.put("mitreTactic", mitre.get("tactic"));
            issue.put("mitreTechnique", mitre.get("technique"));
            out.add(issue);
            if (out.size() >= cap) break;
        }
        return out;
    }

    /** Issues-queue cues: high Falco on hosts that match public compute. */
    public List<Map<String, Object>> issueCues(int limit) {
        int cap = Math.max(1, Math.min(limit, 40));
        List<CloudAssetEntity> assets = assetRepository.findAll();
        List<Map<String, Object>> out = new ArrayList<>();
        for (EdrSyncedAssetEntity a : syncedAssetRepository.findByKindOrderByNameAsc("falco")) {
            if (!("critical".equalsIgnoreCase(a.getStatus()) || "high".equalsIgnoreCase(a.getStatus()))) {
                continue;
            }
            String host = extractHost(a.getName(), a.getMetadataJson());
            CloudAssetEntity match = null;
            for (CloudAssetEntity c : assets) {
                if (!c.isPublicExposure()) continue;
                if (!AgentHostMatcher.isCompute(c.getAssetType())) continue;
                String name = c.getName() == null ? "" : c.getName().toLowerCase(Locale.ROOT);
                if (!host.isBlank() && (name.contains(host) || host.contains(name))) {
                    match = c;
                    break;
                }
            }
            Map<String, Object> issue = new LinkedHashMap<>();
            issue.put("title", "Runtime (Falco): " + a.getName());
            issue.put("severity", "critical".equalsIgnoreCase(a.getStatus()) ? "CRITICAL" : "HIGH");
            issue.put("category", "RUNTIME");
            issue.put("type", "FALCO_ALERT");
            issue.put("agentCovered", true);
            issue.put("provider", "falco");
            if (match != null) {
                issue.put("assetId", match.getId().toString());
                issue.put("title", "Public compute + Falco alert: " + match.getName());
                issue.put("severity", "CRITICAL");
                List<String> owners = AttackPathRankerService.ownersFromTags(match.getTagsJson());
                issue.put("owners", owners);
                issue.put("assignee", owners.isEmpty() ? null : owners.get(0));
            }
            Map<String, Object> mitre = RuntimeCorrelationService.mitreForTitle(String.valueOf(issue.get("title")));
            issue.put("mitreTactic", mitre.get("tactic"));
            issue.put("mitreTechnique", mitre.get("technique"));
            out.add(issue);
            if (out.size() >= cap) break;
        }
        return out;
    }

    /** Issues-queue cues: osquery-detected sensitive listener on hosts that match public compute. */
    public List<Map<String, Object>> osqueryIssueCues(int limit) {
        int cap = Math.max(1, Math.min(limit, 40));
        List<CloudAssetEntity> assets = assetRepository.findAll();
        List<Map<String, Object>> out = new ArrayList<>();
        for (EdrSyncedAssetEntity a : syncedAssetRepository.findByKindOrderByNameAsc("osquery")) {
            if (!"warn".equalsIgnoreCase(a.getStatus())) {
                continue;
            }
            String host = extractHost(a.getName(), a.getMetadataJson());
            CloudAssetEntity match = null;
            for (CloudAssetEntity c : assets) {
                if (!c.isPublicExposure()) continue;
                if (!AgentHostMatcher.isCompute(c.getAssetType())) continue;
                String name = c.getName() == null ? "" : c.getName().toLowerCase(Locale.ROOT);
                if (!host.isBlank() && (name.contains(host) || host.contains(name))) {
                    match = c;
                    break;
                }
            }
            Map<String, Object> issue = new LinkedHashMap<>();
            issue.put("title", "Runtime (osquery): " + a.getName());
            issue.put("severity", "HIGH");
            issue.put("category", "RUNTIME");
            issue.put("type", "OSQUERY_SENSITIVE_LISTENER");
            issue.put("agentCovered", true);
            issue.put("provider", "osquery");
            if (match != null) {
                issue.put("assetId", match.getId().toString());
                issue.put("title", "Public compute + sensitive listener (osquery): " + match.getName());
                issue.put("severity", "CRITICAL");
                List<String> owners = AttackPathRankerService.ownersFromTags(match.getTagsJson());
                issue.put("owners", owners);
                issue.put("assignee", owners.isEmpty() ? null : owners.get(0));
            }
            issue.put("mitreTactic", "Discovery");
            issue.put("mitreTechnique", "T1046");
            out.add(issue);
            if (out.size() >= cap) break;
        }
        return out;
    }

    /**
     * Correlation-friendly finding drafts combining Falco alert cues and osquery sensitive-port
     * cues — a convenience for callers (e.g. IMPORT ingest, toxic-path evaluation) that want
     * runtime signals expressed as {@link FindingDraft}s rather than raw cue maps.
     */
    public List<FindingDraft> issueFindingDrafts(int limit) {
        List<FindingDraft> out = new ArrayList<>();
        for (Map<String, Object> cue : issueCues(limit)) {
            out.add(new FindingDraft()
                    .setTitle(String.valueOf(cue.get("title")))
                    .setSeverity("CRITICAL".equals(cue.get("severity")) ? Severity.CRITICAL : Severity.HIGH)
                    .setCategory(FindingCategory.AGENT_GAP)
                    .setSubCategory("FALCO_ALERT")
                    .setLocation(String.valueOf(cue.getOrDefault("assetId", "falco")))
                    .setComplianceTags("RUNTIME|FALCO")
                    .setEngineUsed("runtime-ingest")
                    .setRawTool("falco")
                    .setFingerprint("runtime|falco-cue|" + cue.get("title")));
        }
        for (Map<String, Object> cue : osqueryIssueCues(limit)) {
            out.add(new FindingDraft()
                    .setTitle(String.valueOf(cue.get("title")))
                    .setSeverity("CRITICAL".equals(cue.get("severity")) ? Severity.CRITICAL : Severity.HIGH)
                    .setCategory(FindingCategory.AGENT_GAP)
                    .setSubCategory("OSQUERY_LISTEN")
                    .setLocation(String.valueOf(cue.getOrDefault("assetId", "osquery")))
                    .setComplianceTags("RUNTIME|OSQUERY")
                    .setEngineUsed("runtime-ingest")
                    .setRawTool("osquery")
                    .setFingerprint("runtime|osquery-cue|" + cue.get("title")));
        }
        return out;
    }

    private boolean correlateHost(String host) {
        if (host == null || host.isBlank() || "unknown-host".equals(host)) return false;
        String h = host.toLowerCase(Locale.ROOT);
        for (CloudAssetEntity a : assetRepository.findAll()) {
            String name = a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT);
            if (!name.isBlank() && (name.contains(h) || h.contains(name))) return true;
        }
        return false;
    }

    private void upsert(String kind, String externalId, String name, String status, String meta) {
        if (externalId == null || externalId.isBlank()) externalId = kind + "|" + UUID.randomUUID();
        EdrSyncedAssetEntity a = syncedAssetRepository
                .findByProviderAndKindAndExternalId("opensource", kind, externalId)
                .orElseGet(EdrSyncedAssetEntity::new);
        if (a.getId() == null) a.setId(UUID.randomUUID());
        a.setProvider("opensource");
        a.setKind(kind);
        a.setExternalId(externalId.length() > 200 ? externalId.substring(0, 200) : externalId);
        a.setName(name == null ? externalId : (name.length() > 200 ? name.substring(0, 200) : name));
        a.setStatus(status);
        a.setMetadataJson(meta == null ? "{}" : meta.substring(0, Math.min(meta.length(), 4000)));
        a.setSyncedAt(Instant.now());
        syncedAssetRepository.save(a);
    }

    private List<JsonNode> flattenEvents(Object body, String... arrayKeys) {
        List<JsonNode> out = new ArrayList<>();
        try {
            JsonNode root = mapper.valueToTree(body);
            if (root == null || root.isNull()) return out;
            if (root.isArray()) {
                root.forEach(out::add);
                return out;
            }
            for (String key : arrayKeys) {
                JsonNode arr = root.path(key);
                if (arr.isArray()) {
                    arr.forEach(out::add);
                    return out;
                }
            }
            // NDJSON-like single object
            out.add(root);
        } catch (Exception ignored) {
        }
        return out;
    }

    private static String mapPriority(String p) {
        String s = p == null ? "" : p.toLowerCase(Locale.ROOT);
        if (s.contains("critical") || s.contains("emerg")) return "critical";
        if (s.contains("error") || s.contains("alert") || s.contains("high")) return "high";
        if (s.contains("warn")) return "warn";
        return "info";
    }

    private static boolean isSensitivePort(String port) {
        try {
            int p = Integer.parseInt(port.trim());
            return p == 80 || p == 443 || p == 8080 || p == 8443 || p == 3306 || p == 5432
                    || p == 6379 || p == 27017 || p == 9200;
        } catch (Exception e) {
            return false;
        }
    }

    private static String extractHost(String name, String meta) {
        if (name != null && name.contains(" @ ")) {
            return name.substring(name.lastIndexOf(" @ ") + 3).trim().toLowerCase(Locale.ROOT);
        }
        if (meta != null && meta.contains("\"hostname\"")) {
            int i = meta.indexOf("\"hostname\"");
            int q1 = meta.indexOf('"', meta.indexOf(':', i) + 1);
            int q2 = meta.indexOf('"', q1 + 1);
            if (q1 >= 0 && q2 > q1) return meta.substring(q1 + 1, q2).toLowerCase(Locale.ROOT);
        }
        return name == null ? "" : name.toLowerCase(Locale.ROOT);
    }

    private static String text(JsonNode n, String path, String def) {
        if (n == null) return def;
        if (path.contains(".")) {
            JsonNode cur = n;
            for (String p : path.split("\\.")) {
                cur = cur.path(p);
            }
            String v = cur.asText("");
            return v.isBlank() ? def : v;
        }
        String v = n.path(path).asText("");
        return v.isBlank() ? def : v;
    }
}
