package com.vulnscan.engine.edr;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.EdrAlertEntity;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrAlertRepository;
import com.vulnscan.core.spi.FindingDraft;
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
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * EDR console: live CrowdStrike / Microsoft Defender sync, ingest, triage, contain/lift.
 */
@Service
public class EdrConsoleService {

    private final EdrAgentRepository agentRepository;
    private final EdrAlertRepository alertRepository;
    private final EdrInventoryParser parser;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public EdrConsoleService(EdrAgentRepository agentRepository,
                             EdrAlertRepository alertRepository,
                             EdrInventoryParser parser,
                             AuditService auditService) {
        this.agentRepository = agentRepository;
        this.alertRepository = alertRepository;
        this.parser = parser;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> ingestJson(String json, String format) {
        List<FindingDraft> findings = parser.parse(json, format);
        int agents = 0;
        int alerts = 0;
        String provider = format == null || format.isBlank() || "auto".equalsIgnoreCase(format)
                ? "xdr" : format.toLowerCase();
        for (FindingDraft f : findings) {
            if (f.getSubCategory() != null && f.getSubCategory().contains("ALERT")) {
                upsertAlert(provider, f.getFingerprint(), f.getTitle(),
                        f.getSeverity() == null ? "MEDIUM" : f.getSeverity().name(),
                        f.getLocation(), f.getDescription());
                alerts++;
            } else if (f.getCategory() != null && f.getCategory().name().equals("AGENT_GAP")) {
                String host = f.getLocation() == null ? "unknown" : f.getLocation();
                upsertAgent(provider, host, null, f.getSubCategory(), null, null, null);
                agents++;
            }
        }
        try {
            JsonNode root = mapper.readTree(json);
            JsonNode resources = root.path("resources");
            if (resources.isArray()) {
                for (JsonNode d : resources) {
                    String host = d.path("hostname").asText("");
                    if (host.isBlank()) continue;
                    upsertAgent("crowdstrike", host, d.path("device_id").asText(null),
                            d.path("status").asText("unknown"),
                            d.path("platform_name").asText(null),
                            d.path("agent_version").asText(null),
                            d.toString());
                    agents++;
                }
            }
            JsonNode detections = root.path("resources").isMissingNode() ? root.path("detections") : root.path("resources");
            if (root.has("detections") && root.path("detections").isArray()) {
                for (JsonNode d : root.path("detections")) {
                    upsertAlert("crowdstrike",
                            d.path("detection_id").asText(d.path("id").asText(null)),
                            d.path("max_severity_displayname").asText(d.path("name").asText("Detection")),
                            d.path("max_severity_displayname").asText("HIGH"),
                            d.path("device").path("hostname").asText(d.path("hostname").asText("")),
                            d.path("behaviors").toString());
                    alerts++;
                }
            }
        } catch (Exception ignored) {
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("findingsParsed", findings.size());
        m.put("agentsUpserted", agents);
        m.put("alertsCreated", alerts);
        return m;
    }

    @Transactional
    public Map<String, Object> syncLive(String provider) {
        String p = provider == null ? "auto" : provider.toLowerCase();
        Map<String, Object> result = new LinkedHashMap<>();
        if ("crowdstrike".equals(p) || "auto".equals(p)) {
            result.put("crowdstrike", syncCrowdStrike());
        }
        if ("defender".equals(p) || "auto".equals(p)) {
            result.put("defender", syncDefender());
        }
        if (!result.containsKey("crowdstrike") && !result.containsKey("defender")) {
            throw new IllegalArgumentException("provider must be crowdstrike, defender, or auto");
        }
        result.put("overview", overview());
        return result;
    }

    private Map<String, Object> syncCrowdStrike() {
        Map<String, Object> r = new LinkedHashMap<>();
        String clientId = env("CROWDSTRIKE_CLIENT_ID");
        String secret = env("CROWDSTRIKE_CLIENT_SECRET");
        String base = env("CROWDSTRIKE_BASE_URL");
        if (base.isBlank()) base = "https://api.crowdstrike.com";
        if (clientId.isBlank() || secret.isBlank()) {
            r.put("mode", "skipped");
            r.put("message", "Set CROWDSTRIKE_CLIENT_ID and CROWDSTRIKE_CLIENT_SECRET");
            return r;
        }
        try {
            String token = crowdstrikeToken(base, clientId, secret);
            int agents = 0;
            int alerts = 0;
            // Devices
            JsonNode devices = csGet(base, token, "/devices/queries/devices/v1?limit=100");
            if (devices != null) {
                List<String> ids = new java.util.ArrayList<>();
                for (JsonNode id : devices.path("resources")) ids.add(id.asText());
                if (!ids.isEmpty()) {
                    String body = mapper.writeValueAsString(Map.of("ids", ids));
                    JsonNode details = csPost(base, token, "/devices/entities/devices/v2", body);
                    if (details != null) {
                        for (JsonNode d : details.path("resources")) {
                            upsertAgent("crowdstrike",
                                    d.path("hostname").asText("unknown"),
                                    d.path("device_id").asText(null),
                                    d.path("status").asText("unknown"),
                                    d.path("platform_name").asText(null),
                                    d.path("agent_version").asText(null),
                                    d.toString());
                            agents++;
                        }
                    }
                }
            }
            // Detections / alerts
            JsonNode dets = csGet(base, token, "/detects/queries/detects/v1?limit=50");
            if (dets != null) {
                List<String> ids = new java.util.ArrayList<>();
                for (JsonNode id : dets.path("resources")) ids.add(id.asText());
                if (!ids.isEmpty()) {
                    String body = mapper.writeValueAsString(Map.of("ids", ids));
                    JsonNode details = csPost(base, token, "/detects/entities/summaries/GET/v1", body);
                    if (details != null) {
                        for (JsonNode d : details.path("resources")) {
                            upsertAlert("crowdstrike",
                                    d.path("detection_id").asText(null),
                                    d.path("max_severity_displayname").asText("CrowdStrike detection"),
                                    mapCsSeverity(d.path("max_severity").asInt(3)),
                                    d.path("device").path("hostname").asText(""),
                                    d.path("behaviors").toString());
                            alerts++;
                        }
                    }
                }
            }
            r.put("mode", "live");
            r.put("agents", agents);
            r.put("alerts", alerts);
            auditService.record("EDR_SYNC", "api", "CrowdStrike", "sync", "agents=" + agents + " alerts=" + alerts);
        } catch (Exception e) {
            r.put("mode", "error");
            r.put("error", e.getMessage());
        }
        return r;
    }

    private Map<String, Object> syncDefender() {
        Map<String, Object> r = new LinkedHashMap<>();
        String token = defenderToken();
        if (token.isBlank()) {
            r.put("mode", "skipped");
            r.put("message", "Set DEFENDER_ACCESS_TOKEN or DEFENDER_TENANT_ID/CLIENT_ID/CLIENT_SECRET");
            return r;
        }
        try {
            int agents = 0;
            int alerts = 0;
            JsonNode machines = defenderGet(token, "https://api.securitycenter.microsoft.com/api/machines?$top=100");
            if (machines != null) {
                for (JsonNode m : machines.path("value")) {
                    upsertAgent("defender",
                            m.path("computerDnsName").asText(m.path("id").asText("unknown")),
                            m.path("id").asText(null),
                            m.path("healthStatus").asText("unknown"),
                            m.path("osPlatform").asText(null),
                            m.path("agentVersion").asText(null),
                            m.toString());
                    agents++;
                }
            }
            JsonNode al = defenderGet(token, "https://api.securitycenter.microsoft.com/api/alerts?$top=50");
            if (al != null) {
                for (JsonNode a : al.path("value")) {
                    upsertAlert("defender",
                            a.path("id").asText(null),
                            a.path("title").asText("Defender alert"),
                            a.path("severity").asText("medium").toUpperCase(),
                            a.path("computerDnsName").asText(""),
                            a.path("description").asText(""));
                    alerts++;
                }
            }
            r.put("mode", "live");
            r.put("agents", agents);
            r.put("alerts", alerts);
            auditService.record("EDR_SYNC", "api", "Defender", "sync", "agents=" + agents + " alerts=" + alerts);
        } catch (Exception e) {
            r.put("mode", "error");
            r.put("error", e.getMessage());
        }
        return r;
    }

    public Map<String, Object> overview() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("agents", agentRepository.count());
        m.put("online", agentRepository.findByStatusIgnoreCase("online").size());
        m.put("openAlerts", alertRepository.countByStatus("open"));
        m.put("contained", agentRepository.countByContainedTrue());
        m.put("crowdstrikeConfigured", !env("CROWDSTRIKE_CLIENT_ID").isBlank());
        m.put("defenderConfigured", !defenderToken().isBlank() || !env("DEFENDER_ACCESS_TOKEN").isBlank()
                || !env("DEFENDER_CLIENT_ID").isBlank());
        m.put("recentAlerts", alertRepository.findTop100ByOrderByCreatedAtDesc().stream().limit(20).toList());
        m.put("agentsSample", agentRepository.findAll().stream().limit(50).toList());
        return m;
    }

    public List<EdrAgentEntity> agents() {
        return agentRepository.findAll();
    }

    public List<EdrAlertEntity> openAlerts() {
        return alertRepository.findByStatusOrderByCreatedAtDesc("open");
    }

    @Transactional
    public EdrAlertEntity triage(UUID alertId, String status) {
        EdrAlertEntity a = alertRepository.findById(alertId)
                .orElseThrow(() -> new IllegalArgumentException("Alert not found"));
        a.setStatus(status == null ? "closed" : status.toLowerCase());
        a.setUpdatedAt(Instant.now());
        auditService.record("EDR_ALERT_TRIAGE", "api", "EdrAlert", alertId.toString(), a.getStatus());
        return alertRepository.save(a);
    }

    @Transactional
    public Map<String, Object> contain(UUID agentId, Map<String, ?> body) {
        return containAction(agentId, true, body);
    }

    @Transactional
    public Map<String, Object> liftContain(UUID agentId, Map<String, ?> body) {
        return containAction(agentId, false, body);
    }

    /** @deprecated use confirmed overload */
    @Transactional
    public Map<String, Object> contain(UUID agentId) {
        return contain(agentId, Map.of("confirmAction", true, "reason", "legacy-call", "dryRun", true));
    }

    /** @deprecated use confirmed overload */
    @Transactional
    public Map<String, Object> liftContain(UUID agentId) {
        return liftContain(agentId, Map.of("confirmAction", true, "reason", "legacy-call", "dryRun", true));
    }

    private Map<String, Object> containAction(UUID agentId, boolean contain, Map<String, ?> body) {
        if (!EdrActionGate.actionsEnabled()) {
            throw new IllegalStateException("EDR actions disabled (VULNSCAN_EDR_ACTIONS=false)");
        }
        EdrActionGate.requireConfirmed(body, contain ? "contain" : "lift");
        EdrAgentEntity agent = agentRepository.findById(agentId)
                .orElseThrow(() -> new IllegalArgumentException("Agent not found"));
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("agentId", agentId.toString());
        result.put("hostname", agent.getHostname());
        result.put("provider", agent.getProvider());
        result.put("action", contain ? "contain" : "lift");
        result.put("reason", EdrActionGate.reason(body));
        if (EdrActionGate.dryRun(body)) {
            result.put("mode", "dry-run");
            result.put("accepted", true);
            result.put("message", "Dry-run: would " + (contain ? "contain" : "lift") + " " + agent.getHostname());
            result.put("contained", agent.isContained());
            auditService.record(contain ? "EDR_CONTAIN_DRY_RUN" : "EDR_LIFT_DRY_RUN", "api", "EdrAgent",
                    agentId.toString(), EdrActionGate.reason(body));
            return result;
        }
        boolean ok = false;
        if ("crowdstrike".equalsIgnoreCase(agent.getProvider())) {
            ok = containCrowdStrike(agent.getExternalId(), result, contain);
        } else if ("defender".equalsIgnoreCase(agent.getProvider())) {
            ok = containDefender(agent.getExternalId(), result, contain);
        } else {
            result.put("mode", "local");
            result.put("message", "No vendor API — updated locally");
            ok = true;
        }
        if (ok) {
            agent.setContained(contain);
            agent.setStatus(contain ? "contained" : "online");
            agentRepository.save(agent);
            auditService.record(contain ? "EDR_CONTAIN" : "EDR_LIFT", "api", "EdrAgent",
                    agentId.toString(), agent.getHostname() + "|" + EdrActionGate.reason(body));
        }
        result.put("contained", agent.isContained());
        result.put("accepted", ok);
        return result;
    }

    private void upsertAgent(String provider, String host, String externalId, String status,
                             String platform, String version, String meta) {
        EdrAgentEntity agent = agentRepository.findByProviderAndHostname(provider, host)
                .orElseGet(EdrAgentEntity::new);
        if (agent.getId() == null) agent.setId(UUID.randomUUID());
        agent.setProvider(provider);
        agent.setHostname(host);
        if (externalId != null) agent.setExternalId(externalId);
        agent.setStatus(status == null ? "unknown" : status);
        if (platform != null) agent.setPlatform(platform);
        if (version != null) agent.setAgentVersion(version);
        agent.setLastSeenAt(Instant.now());
        if (meta != null) {
            agent.setMetadataJson(meta.substring(0, Math.min(meta.length(), 4000)));
        }
        agentRepository.save(agent);
    }

    private void upsertAlert(String provider, String externalId, String title, String severity,
                             String hostname, String description) {
        EdrAlertEntity a;
        if (externalId != null && !externalId.isBlank()) {
            a = alertRepository.findByProviderAndExternalId(provider, externalId)
                    .orElseGet(EdrAlertEntity::new);
        } else {
            a = new EdrAlertEntity();
        }
        if (a.getId() == null) {
            a.setId(UUID.randomUUID());
            a.setCreatedAt(Instant.now());
            a.setStatus("open");
        }
        a.setProvider(provider);
        a.setExternalId(externalId);
        a.setTitle(title == null ? "Alert" : title);
        a.setSeverity(severity == null ? "MEDIUM" : severity);
        a.setHostname(hostname);
        a.setDescription(description == null ? "" : description.substring(0, Math.min(description.length(), 4000)));
        a.setUpdatedAt(Instant.now());
        if (!"closed".equalsIgnoreCase(a.getStatus())) {
            a.setStatus("open");
        }
        alertRepository.save(a);
    }

    private boolean containCrowdStrike(String deviceId, Map<String, Object> result, boolean contain) {
        String clientId = env("CROWDSTRIKE_CLIENT_ID");
        String secret = env("CROWDSTRIKE_CLIENT_SECRET");
        String base = env("CROWDSTRIKE_BASE_URL");
        if (base.isBlank()) base = "https://api.crowdstrike.com";
        if (clientId.isBlank() || secret.isBlank() || deviceId == null || deviceId.isBlank()) {
            result.put("mode", "local");
            result.put("message", "Set CROWDSTRIKE_CLIENT_ID/SECRET and device id for live action");
            return true;
        }
        try {
            String token = crowdstrikeToken(base, clientId, secret);
            String action = contain ? "contain" : "lift_containment";
            String body = "{\"ids\":[\"" + deviceId + "\"],\"action_parameters\":[{\"name\":\"comment\",\"value\":\"vulnscan " + action + "\"}]}";
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(base.replaceAll("/$", "") + "/devices/entities/devices-actions/v2?action_name=" + action))
                    .timeout(Duration.ofSeconds(30))
                    .header("Authorization", "Bearer " + token)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            result.put("mode", "crowdstrike");
            result.put("httpStatus", resp.statusCode());
            return resp.statusCode() < 400;
        } catch (Exception e) {
            result.put("error", e.getMessage());
            return false;
        }
    }

    private boolean containDefender(String deviceId, Map<String, Object> result, boolean contain) {
        String token = defenderToken();
        if (token.isBlank() || deviceId == null || deviceId.isBlank()) {
            result.put("mode", "local");
            result.put("message", "Set Defender credentials for live isolation");
            return true;
        }
        try {
            String path = contain ? "/isolate" : "/unisolate";
            String body = "{\"Comment\":\"VulnScan EDR console " + (contain ? "isolation" : "release") + "\"}";
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create("https://api.securitycenter.microsoft.com/api/machines/" + deviceId + path))
                    .timeout(Duration.ofSeconds(30))
                    .header("Authorization", "Bearer " + token)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            result.put("mode", "defender");
            result.put("httpStatus", resp.statusCode());
            return resp.statusCode() < 400;
        } catch (Exception e) {
            result.put("error", e.getMessage());
            return false;
        }
    }

    private String crowdstrikeToken(String base, String clientId, String secret) throws Exception {
        String basic = Base64.getEncoder().encodeToString((clientId + ":" + secret).getBytes(StandardCharsets.UTF_8));
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(base.replaceAll("/$", "") + "/oauth2/token"))
                .header("Authorization", "Basic " + basic)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("client_id=" + clientId + "&client_secret=" + secret))
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        return mapper.readTree(resp.body()).path("access_token").asText();
    }

    private String defenderToken() {
        String direct = env("DEFENDER_ACCESS_TOKEN");
        if (!direct.isBlank()) return direct;
        String tenant = env("DEFENDER_TENANT_ID");
        String clientId = env("DEFENDER_CLIENT_ID");
        String secret = env("DEFENDER_CLIENT_SECRET");
        if (tenant.isBlank() || clientId.isBlank() || secret.isBlank()) return "";
        try {
            String form = "client_id=" + enc(clientId)
                    + "&scope=" + enc("https://api.securitycenter.microsoft.com/.default")
                    + "&client_secret=" + enc(secret)
                    + "&grant_type=client_credentials";
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create("https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0/token"))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(form))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            return mapper.readTree(resp.body()).path("access_token").asText("");
        } catch (Exception e) {
            return "";
        }
    }

    private JsonNode csGet(String base, String token, String path) throws Exception {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(base.replaceAll("/$", "") + path))
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) return null;
        return mapper.readTree(resp.body());
    }

    private JsonNode csPost(String base, String token, String path, String body) throws Exception {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(base.replaceAll("/$", "") + path))
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) return null;
        return mapper.readTree(resp.body());
    }

    private JsonNode defenderGet(String token, String url) throws Exception {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) return null;
        return mapper.readTree(resp.body());
    }

    private static String mapCsSeverity(int score) {
        if (score >= 80) return "CRITICAL";
        if (score >= 50) return "HIGH";
        if (score >= 30) return "MEDIUM";
        return "LOW";
    }

    private String env(String k) {
        return System.getenv().getOrDefault(k, "");
    }

    private static String enc(String s) {
        return java.net.URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
