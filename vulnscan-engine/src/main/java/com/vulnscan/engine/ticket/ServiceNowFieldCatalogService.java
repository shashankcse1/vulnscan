package com.vulnscan.engine.ticket;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.JiraFieldMapEntity;
import com.vulnscan.core.entity.ServiceNowFieldCatalogEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.JiraFieldMapRepository;
import com.vulnscan.core.repository.ServiceNowFieldCatalogRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.URLEncoder;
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
 * Wave 87 — ServiceNow field catalog lite (discover/bind; thin maps reuse jira_field_maps.provider=servicenow).
 */
@Service
public class ServiceNowFieldCatalogService {

    private final ServiceNowFieldCatalogRepository catalogRepository;
    private final JiraFieldMapRepository mapRepository;
    private final FindingRepository findingRepository;
    private final TicketingService ticketingService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public ServiceNowFieldCatalogService(ServiceNowFieldCatalogRepository catalogRepository,
                                         JiraFieldMapRepository mapRepository,
                                         FindingRepository findingRepository,
                                         @Lazy TicketingService ticketingService,
                                         AuditService auditService) {
        this.catalogRepository = catalogRepository;
        this.mapRepository = mapRepository;
        this.findingRepository = findingRepository;
        this.ticketingService = ticketingService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, String q, Boolean custom, String type,
                                    String tableName, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<ServiceNowFieldCatalogEntity> rows = rowsFor(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String table = tableName == null || tableName.isBlank() ? null : tableName.trim();
        for (ServiceNowFieldCatalogEntity e : rows) {
            if (!e.isEnabled()) continue;
            if (custom != null && e.isCustom() != custom) continue;
            if (type != null && !type.isBlank()
                    && (e.getFieldType() == null || !type.equalsIgnoreCase(e.getFieldType()))) continue;
            if (table != null && !table.equalsIgnoreCase(e.getTableName())) continue;
            if (needle != null) {
                String hay = (e.getName() + " " + e.getFieldName() + " "
                        + nullToEmpty(e.getSystemKey()) + " " + e.getTableName()).toLowerCase(Locale.ROOT);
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
        out.put("cue", "ServiceNow field catalog lite — discover/bind (Wave 87)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> get(UUID id) {
        ServiceNowFieldCatalogEntity e = catalogRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Catalog field not found"));
        Map<String, Object> out = view(e);
        out.put("cue", "ServiceNow field catalog entry");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        String tableName = body == null || str(body, "tableName") == null ? "incident" : str(body, "tableName");
        int limit = 100;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 200));
        }

        String instance = firstEnv("SERVICENOW_INSTANCE", "VULNSCAN_SERVICENOW_INSTANCE");
        String user = firstEnv("SERVICENOW_USER", "VULNSCAN_SERVICENOW_USER");
        String pass = firstEnv("SERVICENOW_PASSWORD", "VULNSCAN_SERVICENOW_PASSWORD");

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && instance != null && user != null && pass != null) {
            mode = "servicenow";
            try {
                candidates.addAll(fetchDictionary(instance, user, pass, tableName, limit));
            } catch (Exception ex) {
                mode = "seed(servicenow-failed)";
                candidates.addAll(seedCatalog(tableName, limit));
                Map<String, Object> err = new LinkedHashMap<>();
                err.put("error", ex.getMessage());
                candidates.add(0, err);
            }
        } else {
            mode = forceSeed ? "forceSeed" : "seed(no-servicenow)";
            candidates.addAll(seedCatalog(tableName, limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                if (c.containsKey("error")) continue;
                upserted.add(view(upsert(tenantId, c, mode.startsWith("servicenow") ? "SERVICENOW" : "SEED")));
            }
            auditService.record("SNOW_FIELD_CATALOG_SYNC", actor, "ServiceNowFieldCatalog", null,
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
                : "ServiceNow field catalog synced");
        return out;
    }

    @Transactional
    public Map<String, Object> createMap(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null) throw new IllegalArgumentException("body required");
        String name = str(body, "name");
        String sourcePath = str(body, "sourcePath");
        String fieldName = str(body, "snowFieldId");
        if (fieldName == null) fieldName = str(body, "fieldName");
        if (fieldName == null) fieldName = str(body, "jiraFieldId");
        if (name == null || name.isBlank()) throw new IllegalArgumentException("name is required");
        if (sourcePath == null || sourcePath.isBlank()) {
            throw new IllegalArgumentException("sourcePath is required (e.g. finding.severity)");
        }
        if (fieldName == null || fieldName.isBlank()) {
            throw new IllegalArgumentException("snowFieldId / fieldName is required");
        }
        fieldName = fieldName.trim().toLowerCase(Locale.ROOT);

        JiraFieldMapEntity e = new JiraFieldMapEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setName(name.trim());
        e.setProvider("servicenow");
        e.setSourcePath(sourcePath.trim());
        e.setJiraFieldId(fieldName);
        e.setValueTransform(str(body, "valueTransform") == null ? "IDENTITY" : str(body, "valueTransform"));
        e.setDirection(normalizeDirection(str(body, "direction")));
        e.setEnabled(body.get("enabled") == null || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        e.setCreatedBy(actor);
        mapRepository.save(e);
        auditService.record("SNOW_FIELD_MAP_CREATED", actor, "JiraFieldMap", e.getId().toString(),
                e.getSourcePath() + "→" + e.getJiraFieldId(), tenantId);
        Map<String, Object> out = mapView(e);
        out.put("cue", "ServiceNow field map created (provider=servicenow)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listMaps(UUID tenantId) {
        List<Map<String, Object>> items = new ArrayList<>();
        for (JiraFieldMapEntity e : snowMaps(tenantId)) {
            items.add(mapView(e));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "ServiceNow field maps (Wave 87 thin maps)");
        return out;
    }

    @Transactional
    public Map<String, Object> bindMap(UUID mapId, Map<String, Object> body, UUID tenantId, String actor) {
        JiraFieldMapEntity map = mapRepository.findById(mapId)
                .orElseThrow(() -> new IllegalArgumentException("Field map not found"));
        if (!"servicenow".equalsIgnoreCase(map.getProvider()) && !"snow".equalsIgnoreCase(map.getProvider())) {
            map.setProvider("servicenow");
        }
        ServiceNowFieldCatalogEntity catalog = null;
        if (body != null && body.get("catalogFieldId") != null) {
            catalog = catalogRepository.findById(UUID.fromString(String.valueOf(body.get("catalogFieldId"))))
                    .orElseThrow(() -> new IllegalArgumentException("Catalog field not found"));
        } else {
            String fid = body != null && body.get("snowFieldId") != null
                    ? String.valueOf(body.get("snowFieldId")).trim().toLowerCase(Locale.ROOT)
                    : (body != null && body.get("fieldName") != null
                    ? String.valueOf(body.get("fieldName")).trim().toLowerCase(Locale.ROOT)
                    : map.getJiraFieldId());
            String table = body != null && str(body, "tableName") != null ? str(body, "tableName") : "incident";
            catalog = findByField(tenantId, table, fid)
                    .orElseThrow(() -> new IllegalArgumentException(
                            "Catalog field not found for " + fid + " — sync catalog first"));
        }
        map.setCatalogFieldId(catalog.getId());
        map.setJiraFieldId(catalog.getFieldName());
        map.setUpdatedAt(Instant.now());
        mapRepository.save(map);
        auditService.record("SNOW_FIELD_MAP_BOUND", actor, "JiraFieldMap", mapId.toString(),
                catalog.getFieldName(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mapId", map.getId().toString());
        out.put("name", map.getName());
        out.put("sourcePath", map.getSourcePath());
        out.put("snowFieldId", map.getJiraFieldId());
        out.put("catalogFieldId", catalog.getId().toString());
        out.put("catalogName", catalog.getName());
        out.put("fieldType", catalog.getFieldType());
        out.put("tableName", catalog.getTableName());
        out.put("custom", catalog.isCustom());
        out.put("cue", "Field map bound to ServiceNow catalog entry");
        return out;
    }

    public Map<String, Object> preview(Map<String, Object> body, UUID tenantId) {
        Map<String, Object> context = resolveContext(body);
        Map<String, Object> fields = buildOutboundFields(context, tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("fields", fields);
        out.put("mapCount", fields.size());
        out.put("context", context.keySet());
        out.put("cue", "Outbound ServiceNow field preview (dry)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncFields(String ticketKey, Map<String, Object> body,
                                          UUID tenantId, String actor) {
        if (ticketKey == null || ticketKey.isBlank()) {
            throw new IllegalArgumentException("ticket key required");
        }
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> context = resolveContext(body);
        Map<String, Object> fields = buildOutboundFields(context, tenantId);
        if (body != null && body.get("fields") instanceof Map<?, ?> explicit) {
            for (Map.Entry<?, ?> en : explicit.entrySet()) {
                if (en.getKey() != null && en.getValue() != null) {
                    fields.put(String.valueOf(en.getKey()), en.getValue());
                }
            }
        }
        Map<String, Object> delivery = dryRun
                ? Map.of("delivered", false, "dryRun", true, "wouldUpdate", fields)
                : ticketingService.updateServiceNowFields(ticketKey, fields);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ticketKey", ticketKey);
        out.put("dryRun", dryRun);
        out.put("fields", fields);
        out.put("delivery", delivery);
        out.put("cue", dryRun
                ? "ServiceNow field sync dry-run — set dryRun:false to PATCH incident"
                : "ServiceNow fields synced");
        auditService.record("SNOW_FIELD_SYNC", actor, "Ticket", ticketKey,
                "fields=" + fields.size() + " dryRun=" + dryRun, tenantId);
        return out;
    }

    /** Used by TicketingService.createServiceNow — merge mapped custom fields. */
    public Map<String, Object> outboundFieldsForFinding(FindingEntity f, UUID tenantId) {
        Map<String, Object> ctx = new LinkedHashMap<>();
        if (f != null) {
            ctx.put("finding.severity", f.getSeverity() == null ? null : f.getSeverity().name());
            ctx.put("finding.cveId", f.getCveId());
            ctx.put("finding.packageName", f.getPackageName());
            ctx.put("finding.assignee", f.getAssignee());
            ctx.put("finding.status", f.getStatus() == null ? null : f.getStatus().name());
            ctx.put("finding.fingerprint", f.getFingerprint());
            ctx.put("finding.title", f.getTitle());
        }
        return buildOutboundFields(ctx, tenantId);
    }

    private Map<String, Object> buildOutboundFields(Map<String, Object> context, UUID tenantId) {
        Map<String, Object> fields = new LinkedHashMap<>();
        for (JiraFieldMapEntity map : snowMaps(tenantId)) {
            if (!map.isEnabled()) continue;
            String dir = map.getDirection() == null ? "BOTH" : map.getDirection().toUpperCase(Locale.ROOT);
            if ("INBOUND".equals(dir)) continue;
            Object raw = context.get(map.getSourcePath());
            if (raw == null) continue;
            fields.put(map.getJiraFieldId(), transform(String.valueOf(raw), map.getValueTransform()));
        }
        return fields;
    }

    private Map<String, Object> resolveContext(Map<String, Object> body) {
        Map<String, Object> ctx = new LinkedHashMap<>();
        if (body != null && body.get("values") instanceof Map<?, ?> vals) {
            for (Map.Entry<?, ?> en : vals.entrySet()) {
                if (en.getKey() != null) ctx.put(String.valueOf(en.getKey()), en.getValue());
            }
        }
        if (body != null && body.get("findingId") != null) {
            try {
                UUID id = UUID.fromString(String.valueOf(body.get("findingId")));
                findingRepository.findById(id).ifPresent(f -> {
                    ctx.put("finding.severity", f.getSeverity() == null ? null : f.getSeverity().name());
                    ctx.put("finding.cveId", f.getCveId());
                    ctx.put("finding.packageName", f.getPackageName());
                    ctx.put("finding.title", f.getTitle());
                });
            } catch (Exception ignored) {
            }
        }
        return ctx;
    }

    private List<JiraFieldMapEntity> snowMaps(UUID tenantId) {
        List<JiraFieldMapEntity> out = new ArrayList<>();
        for (JiraFieldMapEntity e : mapRepository.findByProviderAndEnabledTrueOrderByCreatedAtDesc("servicenow")) {
            if (tenantId == null || e.getTenantId() == null || tenantId.equals(e.getTenantId())) {
                out.add(e);
            }
        }
        // also accept provider=snow
        for (JiraFieldMapEntity e : mapRepository.findByProviderAndEnabledTrueOrderByCreatedAtDesc("snow")) {
            if (tenantId == null || e.getTenantId() == null || tenantId.equals(e.getTenantId())) {
                out.add(e);
            }
        }
        return out;
    }

    private List<ServiceNowFieldCatalogEntity> rowsFor(UUID tenantId) {
        if (tenantId == null) return catalogRepository.findAllByOrderByNameAsc();
        List<ServiceNowFieldCatalogEntity> t = catalogRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return catalogRepository.findAllByOrderByNameAsc();
    }

    private Optional<ServiceNowFieldCatalogEntity> findByField(UUID tenantId, String table, String field) {
        if (tenantId != null) {
            Optional<ServiceNowFieldCatalogEntity> t =
                    catalogRepository.findByTenantIdAndTableNameAndFieldName(tenantId, table, field);
            if (t.isPresent()) return t;
        }
        return catalogRepository.findByTableNameAndFieldName(table, field);
    }

    private ServiceNowFieldCatalogEntity upsert(UUID tenantId, Map<String, Object> c, String source) {
        String fieldName = String.valueOf(c.get("fieldName")).trim().toLowerCase(Locale.ROOT);
        String table = c.get("tableName") == null ? "incident" : String.valueOf(c.get("tableName"));
        ServiceNowFieldCatalogEntity e = findByField(tenantId, table, fieldName)
                .orElseGet(ServiceNowFieldCatalogEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setFieldName(fieldName);
            e.setTableName(table);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", fieldName)));
        e.setFieldType(c.get("fieldType") == null ? null : String.valueOf(c.get("fieldType")));
        e.setCustom(Boolean.parseBoolean(String.valueOf(c.getOrDefault("custom", false))));
        e.setSystemKey(c.get("systemKey") == null ? null : String.valueOf(c.get("systemKey")));
        try {
            if (c.get("schema") != null) e.setSchemaJson(mapper.writeValueAsString(c.get("schema")));
        } catch (Exception ignored) {
        }
        e.setSource(source);
        e.setEnabled(true);
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return catalogRepository.save(e);
    }

    private List<Map<String, Object>> seedCatalog(String tableName, int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] rows = {
                {"short_description", "Short description", "string", false, "short_description"},
                {"description", "Description", "string", false, "description"},
                {"urgency", "Urgency", "integer", false, "urgency"},
                {"impact", "Impact", "integer", false, "impact"},
                {"priority", "Priority", "integer", false, "priority"},
                {"assignment_group", "Assignment group", "reference", false, "assignment_group"},
                {"state", "State", "integer", false, "state"},
                {"u_severity", "Vuln Severity", "string", true, null},
                {"u_cve_id", "CVE ID", "string", true, null},
                {"u_package_name", "Package Name", "string", true, null},
                {"u_epss_score", "EPSS Score", "decimal", true, null},
                {"u_kev_listed", "KEV Listed", "boolean", true, null},
                {"u_risk_score", "Risk Score", "decimal", true, null},
        };
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("fieldName", r[0]);
            m.put("name", r[1]);
            m.put("fieldType", r[2]);
            m.put("custom", r[3]);
            m.put("systemKey", r[4]);
            m.put("tableName", tableName == null ? "incident" : tableName);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> fetchDictionary(String instance, String user, String pass,
                                                      String tableName, int limit) throws Exception {
        String base = instance.startsWith("http")
                ? instance.replaceAll("/$", "")
                : "https://" + instance + ".service-now.com";
        String query = "name=" + URLEncoder.encode(tableName, StandardCharsets.UTF_8)
                + "^elementISNOTEMPTY";
        String url = base + "/api/now/table/sys_dictionary?sysparm_query=" + query
                + "&sysparm_fields=element,column_label,internal_type,active"
                + "&sysparm_limit=" + limit;
        String auth = Base64.getEncoder().encodeToString((user + ":" + pass).getBytes(StandardCharsets.UTF_8));
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Basic " + auth)
                .header("Accept", "application/json")
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("ServiceNow " + resp.statusCode());
        }
        JsonNode arr = mapper.readTree(resp.body()).path("result");
        List<Map<String, Object>> out = new ArrayList<>();
        if (!arr.isArray()) return out;
        for (JsonNode n : arr) {
            if (out.size() >= limit) break;
            String element = n.path("element").asText("");
            if (element.isBlank()) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("fieldName", element.toLowerCase(Locale.ROOT));
            m.put("name", n.path("column_label").asText(element));
            m.put("fieldType", n.path("internal_type").asText("string"));
            m.put("custom", element.startsWith("u_"));
            m.put("systemKey", element.startsWith("u_") ? null : element);
            m.put("tableName", tableName);
            out.add(m);
        }
        return out;
    }

    private static Object transform(String raw, String transform) {
        if (transform == null || "IDENTITY".equalsIgnoreCase(transform)) return raw;
        if ("SEVERITY_TO_URGENCY".equalsIgnoreCase(transform)
                || "SEVERITY_TO_JIRA".equalsIgnoreCase(transform)) {
            return switch (raw == null ? "" : raw.toUpperCase(Locale.ROOT)) {
                case "CRITICAL" -> "1";
                case "HIGH" -> "2";
                case "MEDIUM" -> "3";
                case "LOW" -> "4";
                default -> "3";
            };
        }
        if ("UPPER".equalsIgnoreCase(transform)) return raw == null ? null : raw.toUpperCase(Locale.ROOT);
        if ("LOWER".equalsIgnoreCase(transform)) return raw == null ? null : raw.toLowerCase(Locale.ROOT);
        return raw;
    }

    private static Map<String, Object> view(ServiceNowFieldCatalogEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("fieldName", e.getFieldName());
        m.put("snowFieldId", e.getFieldName());
        m.put("name", e.getName());
        m.put("tableName", e.getTableName());
        m.put("fieldType", e.getFieldType());
        m.put("custom", e.isCustom());
        m.put("systemKey", e.getSystemKey());
        m.put("source", e.getSource());
        m.put("enabled", e.isEnabled());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private static Map<String, Object> mapView(JiraFieldMapEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("name", e.getName());
        m.put("provider", e.getProvider());
        m.put("sourcePath", e.getSourcePath());
        m.put("snowFieldId", e.getJiraFieldId());
        m.put("jiraFieldId", e.getJiraFieldId());
        m.put("catalogFieldId", e.getCatalogFieldId() == null ? null : e.getCatalogFieldId().toString());
        m.put("valueTransform", e.getValueTransform());
        m.put("direction", e.getDirection());
        m.put("enabled", e.isEnabled());
        return m;
    }

    private static String normalizeDirection(String raw) {
        if (raw == null || raw.isBlank()) return "BOTH";
        String d = raw.trim().toUpperCase(Locale.ROOT);
        return switch (d) {
            case "OUTBOUND", "INBOUND", "BOTH" -> d;
            default -> "BOTH";
        };
    }

    private static String firstEnv(String a, String b) {
        String v = System.getenv(a);
        if (v == null || v.isBlank()) v = System.getenv(b);
        return v == null || v.isBlank() ? null : v.trim();
    }

    private static String str(Map<String, Object> m, String key) {
        if (m == null || m.get(key) == null) return null;
        String s = String.valueOf(m.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
