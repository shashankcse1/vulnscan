package com.vulnscan.engine.ticket;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.JiraFieldCatalogEntity;
import com.vulnscan.core.entity.JiraFieldMapEntity;
import com.vulnscan.core.repository.JiraFieldCatalogRepository;
import com.vulnscan.core.repository.JiraFieldMapRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Wave 79 — Jira field catalog lite (discover/bind; Wave 66 maps remain the sync engine).
 */
@Service
public class JiraFieldCatalogService {

    private final JiraFieldCatalogRepository catalogRepository;
    private final JiraFieldMapRepository mapRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public JiraFieldCatalogService(JiraFieldCatalogRepository catalogRepository,
                                   JiraFieldMapRepository mapRepository,
                                   AuditService auditService) {
        this.catalogRepository = catalogRepository;
        this.mapRepository = mapRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, String q, Boolean custom, String type,
                                    String projectKey, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<JiraFieldCatalogEntity> rows = rowsFor(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        for (JiraFieldCatalogEntity e : rows) {
            if (!e.isEnabled()) continue;
            if (custom != null && e.isCustom() != custom) continue;
            if (type != null && !type.isBlank()
                    && (e.getFieldType() == null || !type.equalsIgnoreCase(e.getFieldType()))) continue;
            if (projectKey != null && !projectKey.isBlank()
                    && e.getProjectKey() != null && !projectKey.equalsIgnoreCase(e.getProjectKey())) continue;
            if (needle != null) {
                String hay = (e.getName() + " " + e.getJiraFieldId() + " "
                        + nullToEmpty(e.getSystemKey())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(view(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("total", rows.size());
        out.put("customCount", catalogRepository.countByCustomTrue());
        out.put("systemCount", catalogRepository.countByCustomFalse());
        out.put("items", items);
        out.put("cue", "Jira field catalog lite — discover/bind for Wave 66 maps (Wave 79)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> get(UUID id) {
        JiraFieldCatalogEntity e = catalogRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Catalog field not found"));
        Map<String, Object> out = view(e);
        out.put("cue", "Jira field catalog entry");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        String projectKey = body == null ? null : str(body, "projectKey");
        int limit = 100;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 200));
        }

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        String token = firstEnv("JIRA_TOKEN", "JIRA_API_TOKEN");
        String base = firstEnv("JIRA_URL", "JIRA_BASE_URL");
        String email = firstEnv("JIRA_EMAIL", "JIRA_USER");

        if (!forceSeed && token != null && !token.isBlank() && base != null && !base.isBlank()) {
            mode = "jira";
            try {
                candidates.addAll(fetchJiraFields(base, email, token, limit));
            } catch (Exception ex) {
                mode = "seed(jira-failed)";
                candidates.addAll(seedCatalog(projectKey, limit));
                Map<String, Object> err = new LinkedHashMap<>();
                err.put("error", ex.getMessage());
                candidates.add(0, err);
            }
        } else {
            mode = forceSeed ? "forceSeed" : "seed(no-jira)";
            candidates.addAll(seedCatalog(projectKey, limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                if (c.containsKey("error")) continue;
                upserted.add(view(upsert(tenantId, c, mode.startsWith("jira") ? "JIRA" : "SEED")));
            }
            auditService.record("JIRA_FIELD_CATALOG_SYNC", actor, "JiraFieldCatalog", null,
                    "upserted=" + upserted.size() + " mode=" + mode, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Catalog sync dry-run — set dryRun:false to persist; forceSeed for lab"
                : "Jira field catalog synced");
        return out;
    }

    @Transactional
    public Map<String, Object> bindMap(UUID mapId, Map<String, Object> body, UUID tenantId, String actor) {
        JiraFieldMapEntity map = mapRepository.findById(mapId)
                .orElseThrow(() -> new IllegalArgumentException("Field map not found"));
        JiraFieldCatalogEntity catalog = null;
        if (body != null && body.get("catalogFieldId") != null) {
            catalog = catalogRepository.findById(UUID.fromString(String.valueOf(body.get("catalogFieldId"))))
                    .orElseThrow(() -> new IllegalArgumentException("Catalog field not found"));
        } else if (body != null && body.get("jiraFieldId") != null) {
            String fid = normalizeFieldId(String.valueOf(body.get("jiraFieldId")));
            catalog = findByFieldId(tenantId, fid)
                    .orElseThrow(() -> new IllegalArgumentException(
                            "Catalog field not found for " + fid + " — sync catalog first"));
        } else {
            // bind using map's current jiraFieldId
            catalog = findByFieldId(tenantId, map.getJiraFieldId())
                    .orElseThrow(() -> new IllegalArgumentException(
                            "No catalog entry for map jiraFieldId=" + map.getJiraFieldId()
                                    + " — sync catalog or pass catalogFieldId"));
        }
        map.setCatalogFieldId(catalog.getId());
        map.setJiraFieldId(catalog.getJiraFieldId());
        map.setUpdatedAt(Instant.now());
        mapRepository.save(map);
        auditService.record("JIRA_FIELD_MAP_BOUND", actor, "JiraFieldMap", mapId.toString(),
                catalog.getJiraFieldId(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mapId", map.getId().toString());
        out.put("name", map.getName());
        out.put("sourcePath", map.getSourcePath());
        out.put("jiraFieldId", map.getJiraFieldId());
        out.put("catalogFieldId", catalog.getId().toString());
        out.put("catalogName", catalog.getName());
        out.put("fieldType", catalog.getFieldType());
        out.put("custom", catalog.isCustom());
        out.put("cue", "Field map bound to catalog entry");
        return out;
    }

    private List<JiraFieldCatalogEntity> rowsFor(UUID tenantId) {
        if (tenantId == null) return catalogRepository.findAllByOrderByNameAsc();
        List<JiraFieldCatalogEntity> t = catalogRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return catalogRepository.findAllByOrderByNameAsc();
    }

    private Optional<JiraFieldCatalogEntity> findByFieldId(UUID tenantId, String fieldId) {
        if (tenantId != null) {
            Optional<JiraFieldCatalogEntity> t = catalogRepository.findByTenantIdAndJiraFieldId(tenantId, fieldId);
            if (t.isPresent()) return t;
        }
        return catalogRepository.findByJiraFieldId(fieldId);
    }

    private JiraFieldCatalogEntity upsert(UUID tenantId, Map<String, Object> c, String source) {
        String fieldId = normalizeFieldId(String.valueOf(c.get("jiraFieldId")));
        JiraFieldCatalogEntity e = findByFieldId(tenantId, fieldId).orElseGet(JiraFieldCatalogEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setJiraFieldId(fieldId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", fieldId)));
        e.setFieldType(c.get("fieldType") == null ? null : String.valueOf(c.get("fieldType")));
        e.setCustom(Boolean.parseBoolean(String.valueOf(c.getOrDefault("custom", false))));
        e.setSystemKey(c.get("systemKey") == null ? null : String.valueOf(c.get("systemKey")));
        e.setProjectKey(c.get("projectKey") == null ? null : String.valueOf(c.get("projectKey")));
        try {
            if (c.get("schema") != null) e.setSchemaJson(mapper.writeValueAsString(c.get("schema")));
            else if (c.get("schemaJson") != null) e.setSchemaJson(String.valueOf(c.get("schemaJson")));
        } catch (Exception ignored) {
        }
        e.setSource(source);
        e.setEnabled(true);
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return catalogRepository.save(e);
    }

    private List<Map<String, Object>> seedCatalog(String projectKey, int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] rows = {
                {"summary", "Summary", "string", false, "summary"},
                {"description", "Description", "string", false, "description"},
                {"priority", "Priority", "option", false, "priority"},
                {"assignee", "Assignee", "user", false, "assignee"},
                {"status", "Status", "status", false, "status"},
                {"labels", "Labels", "array", false, "labels"},
                {"customfield_10010", "Vuln Severity", "option", true, null},
                {"customfield_10020", "CVE ID", "string", true, null},
                {"customfield_10030", "Package Name", "string", true, null},
                {"customfield_10040", "EPSS Score", "number", true, null},
                {"customfield_10050", "KEV Listed", "option", true, null},
                {"customfield_10060", "Risk Score", "number", true, null},
        };
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("jiraFieldId", r[0]);
            m.put("name", r[1]);
            m.put("fieldType", r[2]);
            m.put("custom", r[3]);
            m.put("systemKey", r[4]);
            if (projectKey != null) m.put("projectKey", projectKey);
            m.put("schema", Map.of("type", r[2], "custom", r[3]));
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> fetchJiraFields(String base, String email, String token, int limit)
            throws Exception {
        String url = base.replaceAll("/+$", "") + "/rest/api/2/field";
        HttpRequest.Builder b = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(20))
                .header("Accept", "application/json")
                .GET();
        if (email != null && !email.isBlank()) {
            String basic = Base64.getEncoder().encodeToString((email + ":" + token).getBytes(StandardCharsets.UTF_8));
            b.header("Authorization", "Basic " + basic);
        } else {
            b.header("Authorization", "Bearer " + token);
        }
        HttpResponse<String> resp = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) {
            throw new IllegalStateException("Jira " + resp.statusCode());
        }
        JsonNode arr = mapper.readTree(resp.body());
        List<Map<String, Object>> out = new ArrayList<>();
        if (!arr.isArray()) return out;
        for (JsonNode n : arr) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            String id = n.path("id").asText();
            m.put("jiraFieldId", id);
            m.put("name", n.path("name").asText(id));
            m.put("custom", n.path("custom").asBoolean(id.startsWith("customfield_")));
            JsonNode schema = n.path("schema");
            m.put("fieldType", schema.path("type").asText("string"));
            if (!m.get("custom").equals(Boolean.TRUE)) m.put("systemKey", id);
            m.put("schema", mapper.convertValue(schema, Map.class));
            out.add(m);
        }
        return out;
    }

    private static Map<String, Object> view(JiraFieldCatalogEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("jiraFieldId", e.getJiraFieldId());
        m.put("name", e.getName());
        m.put("fieldType", e.getFieldType());
        m.put("custom", e.isCustom());
        m.put("systemKey", e.getSystemKey());
        m.put("projectKey", e.getProjectKey());
        m.put("source", e.getSource());
        m.put("enabled", e.isEnabled());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private static String normalizeFieldId(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String s = raw.trim();
        if (s.matches("\\d+")) return "customfield_" + s;
        return s;
    }

    private static String str(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String s = String.valueOf(body.get(key)).trim();
        return s.isEmpty() || "null".equals(s) ? null : s;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static String firstEnv(String a, String b) {
        String v = System.getenv(a);
        if (v != null && !v.isBlank()) return v.trim();
        v = System.getenv(b);
        return v == null || v.isBlank() ? null : v.trim();
    }
}
