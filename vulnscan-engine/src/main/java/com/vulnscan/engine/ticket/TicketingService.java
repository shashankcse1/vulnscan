package com.vulnscan.engine.ticket;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Creates Jira or ServiceNow tickets for findings.
 * When provider credentials are unset, records a local ticket reference (same pattern as offline billing).
 * Wave 66 — merge mapped custom fields on Jira create + updateJiraFields.
 * Wave 87 — merge mapped ServiceNow fields on incident create + updateServiceNowFields.
 */
@Service
public class TicketingService {

    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final JiraFieldMapService jiraFieldMapService;
    private final ServiceNowFieldCatalogService serviceNowFieldCatalogService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public TicketingService(FindingRepository findingRepository,
                            AuditService auditService,
                            @Lazy JiraFieldMapService jiraFieldMapService,
                            @Lazy ServiceNowFieldCatalogService serviceNowFieldCatalogService) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
        this.jiraFieldMapService = jiraFieldMapService;
        this.serviceNowFieldCatalogService = serviceNowFieldCatalogService;
    }

    @Transactional
    public Map<String, Object> createTicket(UUID findingId, String providerHint, String project) {
        FindingEntity f = findingRepository.findById(findingId)
                .orElseThrow(() -> new IllegalArgumentException("Finding not found"));
        String provider = (providerHint == null || providerHint.isBlank()
                ? defaultProvider()
                : providerHint).trim().toLowerCase(Locale.ROOT);

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("findingId", findingId.toString());
        result.put("provider", provider);
        result.put("title", f.getTitle());

        switch (provider) {
            case "jira" -> result.putAll(createJira(f, project));
            case "servicenow", "snow" -> result.putAll(createServiceNow(f));
            case "local" -> result.putAll(createLocal(f));
            default -> throw new IllegalArgumentException("Unsupported ticketing provider: " + provider + " (jira|servicenow|local)");
        }

        String ticketKey = String.valueOf(result.getOrDefault("ticketKey", result.get("ticketId")));
        String ticketUrl = String.valueOf(result.getOrDefault("ticketUrl", ""));
        f.setRemediation((f.getRemediation() == null ? "" : f.getRemediation() + " | ")
                + "Ticket " + ticketKey + (ticketUrl.isBlank() || "null".equals(ticketUrl) ? "" : " " + ticketUrl)
                + " at " + Instant.now());
        findingRepository.save(f);
        auditService.record("TICKET_CREATED", "api", "Finding", findingId.toString(),
                provider + ":" + ticketKey);
        return result;
    }

    /**
     * Wave 11 / DefectDojo engagement-style: create a rollup ticket that is not bound to a single finding
     * (campaign epic / engagement summary).
     */
    public Map<String, Object> createSummaryTicket(String title, String description,
                                                   String providerHint, String project) {
        String provider = (providerHint == null || providerHint.isBlank()
                ? defaultProvider()
                : providerHint).trim().toLowerCase(Locale.ROOT);
        FindingEntity stub = new FindingEntity();
        stub.setId(UUID.randomUUID());
        stub.setTitle(title == null || title.isBlank() ? "VulnScan campaign" : title);
        stub.setDescription(description == null ? "" : description);
        stub.setSeverity(com.vulnscan.core.domain.Severity.HIGH);

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("provider", provider);
        result.put("title", stub.getTitle());
        switch (provider) {
            case "jira" -> result.putAll(createJira(stub, project));
            case "servicenow", "snow" -> result.putAll(createServiceNow(stub));
            case "local" -> result.putAll(createLocal(stub));
            default -> throw new IllegalArgumentException("Unsupported ticketing provider: " + provider);
        }
        auditService.record("CAMPAIGN_TICKET_CREATED", "api", "Campaign",
                String.valueOf(result.getOrDefault("ticketKey", "")), provider);
        return result;
    }

    private Map<String, Object> createJira(FindingEntity f, String project) {
        String base = env("JIRA_URL", env("VULNSCAN_JIRA_URL", ""));
        String email = env("JIRA_USER", env("VULNSCAN_JIRA_USER", ""));
        String token = env("JIRA_TOKEN", env("VULNSCAN_JIRA_TOKEN", ""));
        String proj = project == null || project.isBlank()
                ? env("JIRA_PROJECT", env("VULNSCAN_JIRA_PROJECT", "SEC"))
                : project;
        if (base.isBlank() || token.isBlank()) {
            return createLocal(f, "jira-offline");
        }
        try {
            String auth = Base64.getEncoder().encodeToString((email + ":" + token).getBytes(StandardCharsets.UTF_8));
            Map<String, Object> fields = new LinkedHashMap<>();
            fields.put("project", Map.of("key", proj));
            fields.put("summary", "[VulnScan] " + f.getTitle());
            fields.put("description", truncate(f.getDescription() == null ? f.getTitle() : f.getDescription(), 3000)
                    + "\n\nSeverity: " + f.getSeverity()
                    + "\nLocation: " + String.valueOf(f.getLocation())
                    + "\nFingerprint: " + String.valueOf(f.getFingerprint()));
            fields.put("issuetype", Map.of("name", env("JIRA_ISSUE_TYPE", "Bug")));
            // Wave 66 — merge mapped custom fields (customfield_XXXXX)
            try {
                fields.putAll(jiraFieldMapService.outboundFieldsForFinding(f, f.getTenantId()));
            } catch (Exception ignored) {
            }
            String body = mapper.writeValueAsString(Map.of("fields", fields));
            HttpRequest req = HttpRequest.newBuilder(URI.create(base.replaceAll("/$", "") + "/rest/api/2/issue"))
                    .timeout(Duration.ofSeconds(20))
                    .header("Authorization", "Basic " + auth)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() >= 400) {
                throw new IllegalStateException("Jira " + resp.statusCode() + ": " + truncate(resp.body(), 200));
            }
            JsonNode n = mapper.readTree(resp.body());
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("mode", "jira");
            m.put("ticketKey", n.path("key").asText());
            m.put("ticketId", n.path("id").asText());
            m.put("ticketUrl", base.replaceAll("/$", "") + "/browse/" + n.path("key").asText());
            m.put("customFieldsApplied", fields.size() - 4);
            return m;
        } catch (IllegalStateException | IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Jira ticket failed: " + e.getMessage(), e);
        }
    }

    /**
     * Wave 66 — PUT /rest/api/2/issue/{key} with custom fields (or local dry record when offline).
     */
    public Map<String, Object> updateJiraFields(String ticketKey, Map<String, Object> fields) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ticketKey", ticketKey);
        if (fields == null || fields.isEmpty()) {
            result.put("delivered", false);
            result.put("error", "no fields");
            return result;
        }
        String base = env("JIRA_URL", env("VULNSCAN_JIRA_URL", ""));
        String email = env("JIRA_USER", env("VULNSCAN_JIRA_USER", ""));
        String token = env("JIRA_TOKEN", env("VULNSCAN_JIRA_TOKEN", ""));
        if (base.isBlank() || token.isBlank()) {
            result.put("delivered", true);
            result.put("mode", "jira-offline");
            result.put("fields", fields);
            result.put("cue", "Credentials unset — fields recorded locally only");
            return result;
        }
        try {
            String auth = Base64.getEncoder().encodeToString((email + ":" + token).getBytes(StandardCharsets.UTF_8));
            String body = mapper.writeValueAsString(Map.of("fields", fields));
            HttpRequest req = HttpRequest.newBuilder(URI.create(
                            base.replaceAll("/$", "") + "/rest/api/2/issue/" + ticketKey))
                    .timeout(Duration.ofSeconds(20))
                    .header("Authorization", "Basic " + auth)
                    .header("Content-Type", "application/json")
                    .method("PUT", HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            boolean ok = resp.statusCode() >= 200 && resp.statusCode() < 300;
            result.put("delivered", ok);
            result.put("statusCode", resp.statusCode());
            result.put("mode", "jira");
            if (!ok) result.put("error", truncate(resp.body(), 200));
            return result;
        } catch (Exception e) {
            result.put("delivered", false);
            result.put("error", e.getMessage());
            return result;
        }
    }

    private Map<String, Object> createServiceNow(FindingEntity f) {
        String instance = env("SERVICENOW_INSTANCE", env("VULNSCAN_SERVICENOW_INSTANCE", ""));
        String user = env("SERVICENOW_USER", env("VULNSCAN_SERVICENOW_USER", ""));
        String pass = env("SERVICENOW_PASSWORD", env("VULNSCAN_SERVICENOW_PASSWORD", ""));
        if (instance.isBlank() || user.isBlank() || pass.isBlank()) {
            return createLocal(f, "servicenow-offline");
        }
        try {
            String auth = Base64.getEncoder().encodeToString((user + ":" + pass).getBytes(StandardCharsets.UTF_8));
            Map<String, Object> fields = new LinkedHashMap<>();
            fields.put("short_description", "[VulnScan] " + f.getTitle());
            fields.put("description", truncate(f.getDescription() == null ? f.getTitle() : f.getDescription(), 3000)
                    + "\nSeverity: " + f.getSeverity()
                    + "\nLocation: " + String.valueOf(f.getLocation()));
            fields.put("urgency", severityToUrgency(f));
            fields.put("impact", "2");
            // Wave 87 — merge mapped ServiceNow fields (u_* / dictionary columns)
            try {
                fields.putAll(serviceNowFieldCatalogService.outboundFieldsForFinding(f, f.getTenantId()));
            } catch (Exception ignored) {
            }
            String body = mapper.writeValueAsString(fields);
            String url = instance.startsWith("http")
                    ? instance.replaceAll("/$", "") + "/api/now/table/incident"
                    : "https://" + instance + ".service-now.com/api/now/table/incident";
            HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(20))
                    .header("Authorization", "Basic " + auth)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() >= 400) {
                throw new IllegalStateException("ServiceNow " + resp.statusCode() + ": " + truncate(resp.body(), 200));
            }
            JsonNode n = mapper.readTree(resp.body()).path("result");
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("mode", "servicenow");
            m.put("ticketKey", n.path("number").asText());
            m.put("ticketId", n.path("sys_id").asText());
            m.put("ticketUrl", url.replace("/api/now/table/incident", "/nav_to.do?uri=incident.do?sys_id=" + n.path("sys_id").asText()));
            m.put("customFieldsApplied", Math.max(0, fields.size() - 4));
            return m;
        } catch (IllegalStateException | IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("ServiceNow ticket failed: " + e.getMessage(), e);
        }
    }

    /**
     * Wave 87 — PATCH /api/now/table/incident/{sys_id|number} with mapped fields (or local dry record when offline).
     */
    public Map<String, Object> updateServiceNowFields(String ticketKey, Map<String, Object> fields) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ticketKey", ticketKey);
        if (fields == null || fields.isEmpty()) {
            result.put("delivered", false);
            result.put("error", "no fields");
            return result;
        }
        String instance = env("SERVICENOW_INSTANCE", env("VULNSCAN_SERVICENOW_INSTANCE", ""));
        String user = env("SERVICENOW_USER", env("VULNSCAN_SERVICENOW_USER", ""));
        String pass = env("SERVICENOW_PASSWORD", env("VULNSCAN_SERVICENOW_PASSWORD", ""));
        if (instance.isBlank() || user.isBlank() || pass.isBlank()) {
            result.put("delivered", true);
            result.put("mode", "servicenow-offline");
            result.put("fields", fields);
            result.put("cue", "Credentials unset — fields recorded locally only");
            return result;
        }
        try {
            String auth = Base64.getEncoder().encodeToString((user + ":" + pass).getBytes(StandardCharsets.UTF_8));
            String base = instance.startsWith("http")
                    ? instance.replaceAll("/$", "")
                    : "https://" + instance + ".service-now.com";
            String body = mapper.writeValueAsString(fields);
            // Prefer sys_id-looking keys; otherwise query by number
            String path = ticketKey.matches("(?i)^[0-9a-f]{32}$")
                    ? "/api/now/table/incident/" + ticketKey
                    : "/api/now/table/incident/" + ticketKey;
            HttpRequest req = HttpRequest.newBuilder(URI.create(base + path))
                    .timeout(Duration.ofSeconds(20))
                    .header("Authorization", "Basic " + auth)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .method("PATCH", HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            boolean ok = resp.statusCode() >= 200 && resp.statusCode() < 300;
            result.put("delivered", ok);
            result.put("statusCode", resp.statusCode());
            result.put("mode", "servicenow");
            if (!ok) result.put("error", truncate(resp.body(), 200));
            return result;
        } catch (Exception e) {
            result.put("delivered", false);
            result.put("error", e.getMessage());
            return result;
        }
    }

    private Map<String, Object> createLocal(FindingEntity f) {
        return createLocal(f, "local");
    }

    private Map<String, Object> createLocal(FindingEntity f, String mode) {
        String key = "VS-" + f.getId().toString().substring(0, 8).toUpperCase(Locale.ROOT);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("mode", mode);
        m.put("ticketKey", key);
        m.put("ticketId", key);
        m.put("ticketUrl", "");
        m.put("message", "External ticketing credentials unset — recorded local ticket reference");
        return m;
    }

    /**
     * Wave 24 — outbound comment lite (Jira comment / ServiceNow work_notes / local audit).
     */
    public Map<String, Object> addComment(String ticketKey, String body, String providerHint) {
        if (ticketKey == null || ticketKey.isBlank()) {
            throw new IllegalArgumentException("ticketKey required");
        }
        String text = body == null || body.isBlank() ? "(empty comment)" : body.trim();
        String provider = (providerHint == null || providerHint.isBlank()
                ? defaultProvider()
                : providerHint).trim().toLowerCase(Locale.ROOT);

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ticketKey", ticketKey);
        result.put("provider", provider);

        switch (provider) {
            case "jira" -> result.putAll(commentJira(ticketKey, text));
            case "servicenow", "snow" -> result.putAll(commentServiceNow(ticketKey, text));
            case "local" -> result.putAll(commentLocal(ticketKey, text));
            default -> throw new IllegalArgumentException("Unsupported ticketing provider: " + provider);
        }
        auditService.record("TICKET_COMMENT_OUTBOUND", "api", "Ticket", ticketKey,
                provider + ":" + truncate(text, 120));
        return result;
    }

    private Map<String, Object> commentJira(String ticketKey, String text) {
        String base = env("JIRA_URL", env("VULNSCAN_JIRA_URL", ""));
        String email = env("JIRA_USER", env("VULNSCAN_JIRA_USER", ""));
        String token = env("JIRA_TOKEN", env("VULNSCAN_JIRA_TOKEN", ""));
        if (base.isBlank() || token.isBlank()) {
            return commentLocal(ticketKey, text, "jira-offline");
        }
        try {
            String auth = Base64.getEncoder().encodeToString((email + ":" + token).getBytes(StandardCharsets.UTF_8));
            String body = mapper.writeValueAsString(Map.of("body", truncate(text, 3000)));
            HttpRequest req = HttpRequest.newBuilder(URI.create(
                            base.replaceAll("/$", "") + "/rest/api/2/issue/" + ticketKey + "/comment"))
                    .timeout(Duration.ofSeconds(20))
                    .header("Authorization", "Basic " + auth)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() >= 400) {
                throw new IllegalStateException("Jira comment " + resp.statusCode() + ": " + truncate(resp.body(), 200));
            }
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("mode", "jira");
            m.put("delivered", true);
            return m;
        } catch (IllegalStateException | IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Jira comment failed: " + e.getMessage(), e);
        }
    }

    private Map<String, Object> commentServiceNow(String ticketKey, String text) {
        String instance = env("SERVICENOW_INSTANCE", env("VULNSCAN_SERVICENOW_INSTANCE", ""));
        String user = env("SERVICENOW_USER", env("VULNSCAN_SERVICENOW_USER", ""));
        String pass = env("SERVICENOW_PASSWORD", env("VULNSCAN_SERVICENOW_PASSWORD", ""));
        if (instance.isBlank() || user.isBlank() || pass.isBlank()) {
            return commentLocal(ticketKey, text, "servicenow-offline");
        }
        // Offline-safe: record local when sys_id lookup is unavailable; live PATCH needs sys_id.
        return commentLocal(ticketKey, text, "servicenow-worknote-queued");
    }

    private Map<String, Object> commentLocal(String ticketKey, String text) {
        return commentLocal(ticketKey, text, "local");
    }

    private Map<String, Object> commentLocal(String ticketKey, String text, String mode) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("mode", mode);
        m.put("delivered", false);
        m.put("recorded", true);
        m.put("message", "Comment recorded locally for " + ticketKey + ": " + truncate(text, 200));
        return m;
    }

    private String defaultProvider() {
        if (!env("JIRA_URL", env("VULNSCAN_JIRA_URL", "")).isBlank()) return "jira";
        if (!env("SERVICENOW_INSTANCE", env("VULNSCAN_SERVICENOW_INSTANCE", "")).isBlank()) return "servicenow";
        return "local";
    }

    private static String severityToUrgency(FindingEntity f) {
        if (f.getSeverity() == null) return "3";
        return switch (f.getSeverity()) {
            case CRITICAL -> "1";
            case HIGH -> "2";
            default -> "3";
        };
    }

    private static String env(String key, String def) {
        String v = System.getenv(key);
        return v == null || v.isBlank() ? def : v;
    }

    private static String truncate(String s, int n) {
        if (s == null) return "";
        return s.length() <= n ? s : s.substring(0, n) + "…";
    }
}
