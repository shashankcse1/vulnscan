package com.vulnscan.engine.edr;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.EdrAlertEntity;
import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import com.vulnscan.core.entity.EdrIncidentEntity;
import com.vulnscan.core.entity.EdrIocEntity;
import com.vulnscan.core.entity.EdrPolicyEntity;
import com.vulnscan.core.entity.HostVulnEntity;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrAlertRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.core.repository.EdrIncidentRepository;
import com.vulnscan.core.repository.EdrIocRepository;
import com.vulnscan.core.repository.EdrPolicyRepository;
import com.vulnscan.core.repository.HostVulnRepository;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * EDR control-plane depth (CrowdStrike + Defender): devices, host groups, Discover, ZTA, sensor tokens,
 * Spotlight, incidents, IOCs, prevention/response/device-control policies, gated RTR.
 */
@Service
public class EdrDeepConsoleService {

    private static final Pattern CVE = Pattern.compile("CVE-\\d{4}-\\d{4,}", Pattern.CASE_INSENSITIVE);
    private static final Pattern HASH = Pattern.compile("\\b[a-fA-F0-9]{64}\\b");
    private static final Pattern IPV4 = Pattern.compile("\\b(?:(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\b");

    private final EdrAgentRepository agentRepository;
    private final EdrAlertRepository alertRepository;
    private final EdrIncidentRepository incidentRepository;
    private final EdrIocRepository iocRepository;
    private final HostVulnRepository hostVulnRepository;
    private final EdrPolicyRepository policyRepository;
    private final EdrSyncedAssetRepository syncedAssetRepository;
    private final CrowdStrikeApiClient crowdStrikeApi;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public EdrDeepConsoleService(EdrAgentRepository agentRepository,
                                EdrAlertRepository alertRepository,
                                EdrIncidentRepository incidentRepository,
                                EdrIocRepository iocRepository,
                                HostVulnRepository hostVulnRepository,
                                EdrPolicyRepository policyRepository,
                                EdrSyncedAssetRepository syncedAssetRepository,
                                CrowdStrikeApiClient crowdStrikeApi,
                                AuditService auditService) {
        this.agentRepository = agentRepository;
        this.alertRepository = alertRepository;
        this.incidentRepository = incidentRepository;
        this.iocRepository = iocRepository;
        this.hostVulnRepository = hostVulnRepository;
        this.policyRepository = policyRepository;
        this.syncedAssetRepository = syncedAssetRepository;
        this.crowdStrikeApi = crowdStrikeApi;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> syncDeep(String provider) {
        String p = provider == null ? "auto" : provider.toLowerCase(Locale.ROOT);
        Map<String, Object> result = new LinkedHashMap<>();
        if ("crowdstrike".equals(p) || "auto".equals(p)) {
            result.put("crowdstrike", syncCrowdStrikeDeep());
        }
        if ("defender".equals(p) || "auto".equals(p)) {
            result.put("defender", syncDefenderDeep());
        }
        result.put("incidentsGrouped", groupIncidentsFromAlerts());
        result.put("iocsExtracted", extractIocsFromAlerts());
        result.put("overview", deepOverview());
        return result;
    }

    public Map<String, Object> deepOverview() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("incidentsOpen", incidentRepository.countByStatus("open"));
        m.put("incidents", incidentRepository.count());
        m.put("iocs", iocRepository.count());
        m.put("hostVulns", hostVulnRepository.count());
        m.put("policies", policyRepository.count());
        m.put("criticalHostVulns", hostVulnRepository.countBySeverity("CRITICAL")
                + hostVulnRepository.countBySeverity("critical"));
        m.put("hostGroups", syncedAssetRepository.countByKind("host-group"));
        m.put("discoverApps", syncedAssetRepository.countByKind("discover-app"));
        m.put("sensorTokens", syncedAssetRepository.countByKind("sensor-token"));
        m.put("ztaAssessments", syncedAssetRepository.countByKind("zta"));
        m.put("ztaCritical", syncedAssetRepository.findByKindOrderByNameAsc("zta").stream()
                .filter(a -> "critical".equalsIgnoreCase(a.getStatus())).count());
        m.put("edrUsers", syncedAssetRepository.countByKind("user"));
        m.put("falconUsers", m.get("edrUsers")); // compat
        m.put("userRoles", syncedAssetRepository.countByKind("user-role"));
        m.put("adminRoles", syncedAssetRepository.findByKindOrderByNameAsc("user-role").stream()
                .filter(a -> "admin".equalsIgnoreCase(a.getStatus())).count());
        m.put("identityRisks", syncedAssetRepository.countByKind("identity-risk"));
        long reduced = agentRepository.findAll().stream().filter(EdrAgentEntity::isReducedFunctionality).count();
        m.put("reducedFunctionalityAgents", reduced);
        m.put("containedAgents", agentRepository.findAll().stream().filter(EdrAgentEntity::isContained).count());
        m.put("crowdStrikeApi", crowdStrikeApi.status());
        m.put("falconApi", m.get("crowdStrikeApi")); // compat
        m.put("rtrTemplates", EdrActionGate.rtrTemplates());
        m.put("actionsEnabled", EdrActionGate.actionsEnabled());
        return m;
    }

    public List<EdrSyncedAssetEntity> syncedAssets(String kind) {
        if (kind == null || kind.isBlank()) {
            return syncedAssetRepository.findAll();
        }
        return syncedAssetRepository.findByKindOrderByNameAsc(kind.trim().toLowerCase(Locale.ROOT));
    }

    /** @deprecated use {@link #deepOverview()} */
    @Deprecated
    public Map<String, Object> falconOverview() {
        return deepOverview();
    }

    /** @deprecated use {@link #syncedAssets(String)} */
    @Deprecated
    public List<EdrSyncedAssetEntity> falconAssets(String kind) {
        return syncedAssets(kind);
    }

    public Map<String, Object> coverage() {
        List<EdrAgentEntity> agents = agentRepository.findAll();
        long online = agents.stream().filter(a -> "online".equalsIgnoreCase(a.getStatus())
                || "normal".equalsIgnoreCase(a.getStatus())).count();
        long offline = agents.stream().filter(a -> "offline".equalsIgnoreCase(a.getStatus())).count();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("agents", agents.size());
        m.put("online", online);
        m.put("offline", offline);
        m.put("contained", agents.stream().filter(EdrAgentEntity::isContained).count());
        m.put("reducedFunctionality", agents.stream().filter(EdrAgentEntity::isReducedFunctionality).count());
        m.put("hostGroups", syncedAssetRepository.countByKind("host-group"));
        m.put("sensorTokens", syncedAssetRepository.countByKind("sensor-token"));
        Map<String, Long> byPlatform = new LinkedHashMap<>();
        for (EdrAgentEntity a : agents) {
            String p = a.getPlatform() == null || a.getPlatform().isBlank() ? "unknown" : a.getPlatform();
            byPlatform.merge(p, 1L, Long::sum);
        }
        m.put("byPlatform", byPlatform);
        long ztaCritical = syncedAssetRepository.findByKindOrderByNameAsc("zta").stream()
                .filter(a -> "critical".equalsIgnoreCase(a.getStatus())).count();
        m.put("ztaCritical", ztaCritical);
        m.put("adminRoles", syncedAssetRepository.findByKindOrderByNameAsc("user-role").stream()
                .filter(a -> "admin".equalsIgnoreCase(a.getStatus())).count());
        m.put("identityRisks", syncedAssetRepository.countByKind("identity-risk"));
        long agentsWithLowZta = agentRepository.findAll().stream()
                .filter(a -> a.getMetadataJson() != null
                        && a.getMetadataJson().contains("\"ztaStatus\":\"critical\""))
                .count();
        m.put("agentsWithLowZta", agentsWithLowZta);
        return m;
    }

    public List<EdrIncidentEntity> incidents() {
        return incidentRepository.findTop100ByOrderByUpdatedAtDesc();
    }

    public List<EdrIocEntity> iocs() {
        return iocRepository.findTop200ByOrderByCreatedAtDesc();
    }

    public List<HostVulnEntity> hostVulns() {
        return hostVulnRepository.findTop200ByOrderByCreatedAtDesc();
    }

    public List<EdrPolicyEntity> policies() {
        return policyRepository.findAllByOrderByNameAsc();
    }

    @Transactional
    public EdrIncidentEntity triageIncident(UUID id, String status) {
        EdrIncidentEntity inc = incidentRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Incident not found"));
        inc.setStatus(status == null ? "closed" : status.toLowerCase(Locale.ROOT));
        inc.setUpdatedAt(Instant.now());
        auditService.record("EDR_INCIDENT_TRIAGE", "api", "EdrIncident", id.toString(), inc.getStatus());
        return incidentRepository.save(inc);
    }

    @Transactional
    public Map<String, Object> runRtr(UUID agentId, String command, Map<String, ?> body) {
        if (!EdrActionGate.actionsEnabled()) {
            throw new IllegalStateException("EDR actions disabled (VULNSCAN_EDR_ACTIONS=false)");
        }
        EdrActionGate.requireConfirmed(body, "RTR");
        EdrActionGate.requireAllowedRtrTemplate(command);
        EdrAgentEntity agent = agentRepository.findById(agentId)
                .orElseThrow(() -> new IllegalArgumentException("Agent not found"));
        String cmd = command.trim().toLowerCase(Locale.ROOT);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("agentId", agentId.toString());
        result.put("hostname", agent.getHostname());
        result.put("command", cmd);
        result.put("reason", EdrActionGate.reason(body));
        if (EdrActionGate.dryRun(body)) {
            result.put("mode", "dry-run");
            result.put("accepted", true);
            result.put("message", "Dry-run: RTR would run template '" + cmd + "' on " + agent.getHostname());
            auditService.record("EDR_RTR_DRY_RUN", "api", "EdrAgent", agentId.toString(),
                    cmd + "|" + EdrActionGate.reason(body));
            return result;
        }
        if ("crowdstrike".equalsIgnoreCase(agent.getProvider())) {
            result.putAll(rtrCrowdStrike(agent.getExternalId(), cmd));
        } else if ("defender".equalsIgnoreCase(agent.getProvider())) {
            result.putAll(rtrDefender(agent.getExternalId(), cmd));
        } else {
            result.put("mode", "local");
            result.put("message", "No vendor RTR API — command audited only");
            result.put("accepted", true);
        }
        auditService.record("EDR_RTR", "api", "EdrAgent", agentId.toString(),
                cmd + "|" + EdrActionGate.reason(body));
        return result;
    }

    /** @deprecated use {@link #runRtr(UUID, String, Map)} with confirmation body */
    @Transactional
    public Map<String, Object> runRtr(UUID agentId, String command) {
        return runRtr(agentId, command, Map.of("confirmAction", true, "reason", "legacy-call", "dryRun", true));
    }

    private Map<String, Object> syncCrowdStrikeDeep() {
        Map<String, Object> r = new LinkedHashMap<>();
        CrowdStrikeApiClient.Config cfg = crowdStrikeApi.configFromEnv();
        if (!cfg.configured()) {
            r.put("mode", "skipped");
            r.put("message", "Set CROWDSTRIKE_CLIENT_ID and CROWDSTRIKE_CLIENT_SECRET");
            return r;
        }
        try {
            int devices = syncCsDevices(cfg);
            int groups = syncCsHostGroups(cfg);
            int discover = syncCsDiscover(cfg);
            int tokens = syncCsSensorTokens(cfg);
            int zta = syncCsZta(cfg);
            int users = syncCsUsers(cfg);
            int userRoles = syncCsUserRoles(cfg);
            int vulns = syncCsSpotlightPaged(cfg);
            int incidents = syncCsIncidentsPaged(cfg);
            int iocs = syncCsIocsPaged(cfg);
            int prevention = syncCsPoliciesPaged(cfg, "prevention",
                    "/policy/queries/prevention/v1", "/policy/entities/prevention/v1");
            int response = syncCsPoliciesPaged(cfg, "response",
                    "/policy/queries/response/v1", "/policy/entities/response/v1");
            int deviceControl = syncCsPoliciesPaged(cfg, "device-control",
                    "/policy/queries/device-control/v1", "/policy/entities/device-control/v1");
            r.put("mode", "live");
            r.put("devices", devices);
            r.put("hostGroups", groups);
            r.put("discoverApps", discover);
            r.put("sensorTokens", tokens);
            r.put("zta", zta);
            r.put("users", users);
            r.put("userRoles", userRoles);
            r.put("hostVulns", vulns);
            r.put("incidents", incidents);
            r.put("iocs", iocs);
            r.put("preventionPolicies", prevention);
            r.put("responsePolicies", response);
            r.put("deviceControlPolicies", deviceControl);
            r.put("policies", prevention + response + deviceControl);
            auditService.record("EDR_DEEP_SYNC", "api", "CrowdStrike", "deep",
                    "devices=" + devices + " vulns=" + vulns + " incidents=" + incidents
                            + " groups=" + groups + " discover=" + discover);
        } catch (Exception e) {
            r.put("mode", "error");
            r.put("error", e.getMessage());
        }
        return r;
    }

    private Map<String, Object> syncDefenderDeep() {
        Map<String, Object> r = new LinkedHashMap<>();
        String token = defenderToken();
        if (token.isBlank()) {
            r.put("mode", "skipped");
            r.put("message", "Set Defender credentials");
            return r;
        }
        try {
            int vulns = 0;
            int incidents = 0;
            int iocs = 0;
            JsonNode mv = defenderGet(token,
                    "https://api.securitycenter.microsoft.com/api/vulnerabilities/machinesVulnerabilities?$top=100");
            if (mv != null) {
                for (JsonNode v : mv.path("value")) {
                    upsertHostVuln("defender",
                            v.path("machineId").asText("unknown"),
                            v.path("machineId").asText(null),
                            v.path("cveId").asText(""),
                            v.path("severity").asText("medium").toUpperCase(Locale.ROOT),
                            v.path("productName").asText(""),
                            false);
                    vulns++;
                }
            }
            JsonNode inc = defenderGet(token, "https://api.securitycenter.microsoft.com/api/incidents?$top=50");
            if (inc != null) {
                for (JsonNode i : inc.path("value")) {
                    upsertIncident("defender",
                            i.path("incidentId").asText(i.path("id").asText(null)),
                            i.path("title").asText("Defender incident"),
                            i.path("severity").asText("medium").toUpperCase(Locale.ROOT),
                            i.path("status").asText("open"),
                            firstMachine(i),
                            1,
                            i.path("description").asText(""));
                    incidents++;
                }
            }
            JsonNode indicators = defenderGet(token, "https://api.securitycenter.microsoft.com/api/indicators?$top=50");
            if (indicators != null) {
                for (JsonNode ind : indicators.path("value")) {
                    upsertIoc("defender",
                            ind.path("id").asText(null),
                            ind.path("indicatorType").asText("unknown"),
                            ind.path("indicatorValue").asText(""),
                            ind.path("action").asText("Alert"),
                            ind.path("severity").asText("medium").toUpperCase(Locale.ROOT),
                            "defender-indicator");
                    iocs++;
                }
            }
            // Attack Surface Reduction rules live under Graph deviceManagement/deviceConfigurations,
            // which we do not query here. Never fabricate an "enabled" prevention policy row for
            // ASR — record an honest placeholder so the UI/API can show it was never actually synced.
            upsertPolicy("defender", "asr-default", "Attack Surface Reduction",
                    "prevention", false, 0,
                    "{\"source\":\"defender\",\"cue\":\"placeholder — Graph ASR not synced\"}");
            r.put("mode", "live");
            r.put("hostVulns", vulns);
            r.put("incidents", incidents);
            r.put("iocs", iocs);
            r.put("policies", 0);
            r.put("policiesCue", "placeholder — Graph ASR not synced");
            auditService.record("EDR_DEEP_SYNC", "api", "Defender", "deep",
                    "vulns=" + vulns + " incidents=" + incidents);
        } catch (Exception e) {
            r.put("mode", "error");
            r.put("error", e.getMessage());
        }
        return r;
    }

    private int syncCsDevices(CrowdStrikeApiClient.Config cfg) throws Exception {
        List<String> ids = crowdStrikeApi.queryAllIds(cfg, "/devices/queries/devices/v1", 100, 500);
        List<JsonNode> devices = crowdStrikeApi.entitiesByIds(cfg, "/devices/entities/devices/v2", ids, 100);
        int n = 0;
        for (JsonNode d : devices) {
            String host = d.path("hostname").asText("");
            if (host.isBlank()) host = d.path("device_id").asText("unknown");
            String status = d.path("status").asText("unknown");
            boolean contained = "contained".equalsIgnoreCase(status)
                    || d.path("device_policies").path("prevention").path("applied").asBoolean(false)
                    && "containment_pending".equalsIgnoreCase(status);
            if ("normal".equalsIgnoreCase(status)) status = "online";
            EdrAgentEntity agent = agentRepository.findByProviderAndHostname("crowdstrike", host)
                    .orElseGet(EdrAgentEntity::new);
            if (agent.getId() == null) agent.setId(UUID.randomUUID());
            agent.setProvider("crowdstrike");
            agent.setHostname(host);
            agent.setExternalId(d.path("device_id").asText(null));
            agent.setStatus(contained ? "contained" : status);
            agent.setContained(contained || agent.isContained());
            agent.setPlatform(d.path("platform_name").asText(d.path("os_version").asText("")));
            agent.setAgentVersion(d.path("agent_version").asText(""));
            agent.setLastLoginUser(d.path("last_login_user").asText(""));
            agent.setProductType(d.path("product_type_desc").asText(""));
            agent.setOu(d.path("ou").isArray() && d.path("ou").size() > 0
                    ? d.path("ou").get(0).asText("") : d.path("ou").asText(""));
            agent.setSiteName(d.path("site_name").asText(""));
            agent.setReducedFunctionality(d.path("reduced_functionality_mode").asText("").equalsIgnoreCase("yes")
                    || d.path("reduced_functionality_mode").asBoolean(false));
            agent.setCloudProvider(d.path("service_provider").asText(""));
            agent.setCloudInstanceId(d.path("instance_id").asText(""));
            if (d.path("groups").isArray() && d.path("groups").size() > 0) {
                agent.setHostGroup(d.path("groups").get(0).asText(""));
            }
            agent.setLastSeenAt(Instant.now());
            agent.setMetadataJson(clip(d.toString(), 4000));
            agentRepository.save(agent);
            n++;
        }
        return n;
    }

    private int syncCsHostGroups(CrowdStrikeApiClient.Config cfg) throws Exception {
        List<String> ids = crowdStrikeApi.queryAllIds(cfg, "/devices/queries/host-groups/v1", 50, 200);
        List<JsonNode> groups = crowdStrikeApi.entitiesByIds(cfg, "/devices/entities/host-groups/v1", ids, 50);
        int n = 0;
        for (JsonNode g : groups) {
            upsertSyncedAsset("host-group",
                    g.path("id").asText(null),
                    g.path("name").asText("host-group"),
                    g.path("group_type").asText("static"),
                    g.toString());
            n++;
        }
        return n;
    }

    private int syncCsDiscover(CrowdStrikeApiClient.Config cfg) throws Exception {
        // Discover applications — tolerate missing license / endpoint
        List<String> ids;
        try {
            ids = crowdStrikeApi.queryAllIds(cfg, "/discover/queries/applications/v1", 50, 200);
        } catch (Exception e) {
            return 0;
        }
        if (ids.isEmpty()) return 0;
        List<JsonNode> apps = crowdStrikeApi.entitiesByIds(cfg, "/discover/entities/applications/v1", ids, 50);
        int n = 0;
        for (JsonNode a : apps) {
            String name = a.path("name").asText(a.path("app_name").asText("app"));
            upsertSyncedAsset("discover-app",
                    a.path("id").asText(a.path("cid").asText(null)),
                    name,
                    a.path("is_suspicious").asBoolean(false) ? "suspicious" : "known",
                    a.toString());
            n++;
        }
        return n;
    }

    private int syncCsSensorTokens(CrowdStrikeApiClient.Config cfg) throws Exception {
        JsonNode q;
        try {
            q = crowdStrikeApi.get(cfg, "/installation-tokens/queries/tokens/v1?limit=50");
        } catch (Exception e) {
            return 0;
        }
        if (q == null) return 0;
        List<String> ids = new ArrayList<>();
        for (JsonNode id : q.path("resources")) ids.add(id.asText());
        if (ids.isEmpty()) return 0;
        List<JsonNode> tokens = crowdStrikeApi.entitiesByIds(cfg, "/installation-tokens/entities/tokens/v1", ids, 50);
        int n = 0;
        for (JsonNode t : tokens) {
            // Never persist raw token value — only metadata
            Map<String, Object> safe = new LinkedHashMap<>();
            safe.put("id", t.path("id").asText(""));
            safe.put("label", t.path("label").asText(""));
            safe.put("status", t.path("status").asText(""));
            safe.put("expires_timestamp", t.path("expires_timestamp").asText(""));
            safe.put("created_timestamp", t.path("created_timestamp").asText(""));
            try {
                upsertSyncedAsset("sensor-token",
                        t.path("id").asText(null),
                        t.path("label").asText("install-token"),
                        t.path("status").asText("unknown"),
                        mapper.writeValueAsString(safe));
            } catch (Exception e) {
                upsertSyncedAsset("sensor-token", t.path("id").asText(null),
                        t.path("label").asText("install-token"),
                        t.path("status").asText("unknown"), "{}");
            }
            n++;
        }
        return n;
    }

    private int syncCsZta(CrowdStrikeApiClient.Config cfg) throws Exception {
        // Zero Trust Assessment scores per aid — join onto agents by device_id (externalId)
        List<String> aids;
        try {
            aids = crowdStrikeApi.queryAllIds(cfg, "/zero-trust-assessment/queries/assessments/v1", 50, 200);
        } catch (Exception e) {
            return 0;
        }
        if (aids.isEmpty()) return 0;
        List<JsonNode> assessments = crowdStrikeApi.entitiesByIds(cfg,
                "/zero-trust-assessment/entities/assessments/v1", aids, 50);
        Map<String, EdrAgentEntity> byAid = new LinkedHashMap<>();
        for (EdrAgentEntity ag : agentRepository.findAll()) {
            if ("crowdstrike".equalsIgnoreCase(ag.getProvider()) && ag.getExternalId() != null) {
                byAid.put(ag.getExternalId(), ag);
            }
        }
        int n = 0;
        for (JsonNode a : assessments) {
            String aid = a.path("aid").asText(a.path("id").asText(""));
            String host = a.path("system_serial_number").asText(aid);
            int score = a.path("assessment").path("overall").asInt(
                    a.path("security_score").asInt(0));
            String status = score >= 70 ? "healthy" : score >= 40 ? "warn" : "critical";
            upsertSyncedAsset("zta", aid, "ZTA " + host, status, a.toString());
            EdrAgentEntity agent = byAid.get(aid);
            if (agent != null) {
                stampAgentZta(agent, score, status);
                if (score < 40 && ("online".equalsIgnoreCase(agent.getStatus())
                        || "normal".equalsIgnoreCase(agent.getStatus()))) {
                    upsertSyncedAsset("identity-risk", "zta-low|" + aid,
                            "Low ZTA on " + agent.getHostname(),
                            "critical",
                            "{\"aid\":\"" + aid + "\",\"hostname\":\"" + agent.getHostname()
                                    + "\",\"ztaScore\":" + score + ",\"cue\":\"Falcon ZTA join\"}");
                }
            }
            n++;
        }
        return n;
    }

    private void stampAgentZta(EdrAgentEntity agent, int score, String status) {
        String meta = agent.getMetadataJson() == null || agent.getMetadataJson().isBlank()
                ? "{}" : agent.getMetadataJson();
        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> map = meta.trim().startsWith("{")
                    ? mapper.readValue(meta, Map.class) : new LinkedHashMap<>();
            map.put("ztaScore", score);
            map.put("ztaStatus", status);
            agent.setMetadataJson(clip(mapper.writeValueAsString(map), 4000));
        } catch (Exception e) {
            agent.setMetadataJson(clip("{\"ztaScore\":" + score + ",\"ztaStatus\":\"" + status + "\"}", 4000));
        }
        agentRepository.save(agent);
    }

    private int syncCsUsers(CrowdStrikeApiClient.Config cfg) throws Exception {
        List<String> ids;
        try {
            ids = crowdStrikeApi.queryAllIds(cfg, "/user-management/queries/users/v1", 50, 200);
        } catch (Exception e) {
            return 0;
        }
        if (ids.isEmpty()) return 0;
        List<JsonNode> users = crowdStrikeApi.entitiesByIds(cfg, "/user-management/entities/users/GET/v1", ids, 50);
        int n = 0;
        for (JsonNode u : users) {
            String email = u.path("uid").asText(u.path("email").asText("user"));
            upsertSyncedAsset("user",
                    u.path("uuid").asText(u.path("uid").asText(null)),
                    email,
                    u.path("status").asText("active"),
                    u.toString());
            n++;
        }
        return n;
    }

    /**
     * Identity-adjacent (not Falcon Identity Protection): console user roles → admin risk cues.
     */
    private int syncCsUserRoles(CrowdStrikeApiClient.Config cfg) throws Exception {
        List<String> roleIds;
        try {
            roleIds = crowdStrikeApi.queryAllIds(cfg, "/user-management/queries/roles/v1", 50, 200);
        } catch (Exception e) {
            try {
                roleIds = crowdStrikeApi.queryAllIds(cfg, "/user-management/queries/user-roles/v1", 50, 100);
            } catch (Exception e2) {
                return 0;
            }
        }
        if (roleIds.isEmpty()) return 0;
        List<JsonNode> roles;
        try {
            roles = crowdStrikeApi.entitiesByIds(cfg, "/user-management/entities/roles/v1", roleIds, 50);
        } catch (Exception e) {
            roles = List.of();
            for (String id : roleIds) {
                upsertSyncedAsset("user-role", id, id, "unknown", "{}");
            }
            return roleIds.size();
        }
        int n = 0;
        for (JsonNode role : roles) {
            String id = role.path("id").asText(role.path("uuid").asText(null));
            String name = role.path("display_name").asText(role.path("name").asText("role"));
            String nl = name.toLowerCase(Locale.ROOT);
            boolean admin = nl.contains("admin") || nl.contains("falcon administrator")
                    || nl.contains("super") || nl.contains("crowdstrike");
            upsertSyncedAsset("user-role", id, name, admin ? "admin" : "role", role.toString());
            if (admin) {
                upsertSyncedAsset("identity-risk", "role-admin|" + id,
                        "Falcon console admin role: " + name,
                        "high",
                        "{\"roleId\":\"" + id + "\",\"role\":\"" + name
                                + "\",\"cue\":\"console RBAC — not Falcon Identity Protection\"}");
            }
            n++;
        }
        return n;
    }

    private int syncCsSpotlightPaged(CrowdStrikeApiClient.Config cfg) throws Exception {
        List<String> ids = crowdStrikeApi.queryAllIds(cfg, "/spotlight/queries/vulnerabilities/v1", 50, 300);
        List<JsonNode> vulns = crowdStrikeApi.entitiesByIds(cfg, "/spotlight/entities/vulnerabilities/v2", ids, 50);
        int n = 0;
        for (JsonNode v : vulns) {
            String cve = v.path("cve").path("id").asText(v.path("id").asText(""));
            String host = v.path("host_info").path("hostname").asText(
                    v.path("aid").asText("unknown"));
            upsertHostVuln("crowdstrike", host, v.path("aid").asText(null), cve,
                    mapCsSeverity(v.path("cve").path("base_score").asDouble(5)),
                    v.path("apps").path(0).path("product_name_version").asText(""),
                    v.path("cve").path("exploit_status").asInt(0) > 0
                            || v.path("cve").path("exprt_rating").asText("").equalsIgnoreCase("CRITICAL"));
            n++;
        }
        return n;
    }

    private int syncCsIncidentsPaged(CrowdStrikeApiClient.Config cfg) throws Exception {
        List<String> ids = crowdStrikeApi.queryAllIds(cfg, "/incidents/queries/incidents/v1", 50, 200);
        List<JsonNode> incidents = crowdStrikeApi.entitiesByIds(cfg, "/incidents/entities/incidents/GET/v1", ids, 50);
        int n = 0;
        for (JsonNode i : incidents) {
            upsertIncident("crowdstrike",
                    i.path("incident_id").asText(null),
                    i.path("name").asText("CrowdStrike incident"),
                    mapCsSeverity(i.path("fine_score").asInt(50)),
                    i.path("status").asText("open"),
                    i.path("hosts").path(0).path("hostname").asText(""),
                    Math.max(1, i.path("objectives").size()),
                    i.path("description").asText(i.toString()));
            n++;
        }
        return n;
    }

    private int syncCsIocsPaged(CrowdStrikeApiClient.Config cfg) throws Exception {
        List<String> ids = crowdStrikeApi.queryAllIds(cfg, "/iocs/queries/indicators/v1", 50, 200);
        List<JsonNode> iocs = crowdStrikeApi.entitiesByIds(cfg, "/iocs/entities/indicators/v1", ids, 50);
        if (iocs.isEmpty() && !ids.isEmpty()) {
            // fallback GET
            JsonNode details = crowdStrikeApi.get(cfg, "/iocs/entities/indicators/v1?ids=" + String.join(",", ids));
            if (details != null) {
                for (JsonNode i : details.path("resources")) iocs.add(i);
            }
        }
        int n = 0;
        for (JsonNode i : iocs) {
            upsertIoc("crowdstrike",
                    i.path("id").asText(null),
                    i.path("type").asText("hash"),
                    i.path("value").asText(""),
                    i.path("action").asText("detect"),
                    i.path("severity").asText("medium").toUpperCase(Locale.ROOT),
                    "crowdstrike-ioc");
            n++;
        }
        return n;
    }

    private int syncCsPoliciesPaged(CrowdStrikeApiClient.Config cfg, String type,
                                    String queryPath, String entitiesPath) throws Exception {
        List<String> ids;
        try {
            ids = crowdStrikeApi.queryAllIds(cfg, queryPath, 50, 100);
        } catch (Exception e) {
            return 0;
        }
        List<JsonNode> policies = crowdStrikeApi.entitiesByIds(cfg, entitiesPath, ids, 50);
        int n = 0;
        for (JsonNode p : policies) {
            String settings = p.path("prevention_settings").isMissingNode()
                    ? p.path("settings").toString() : p.path("prevention_settings").toString();
            upsertPolicy("crowdstrike",
                    p.path("id").asText(null),
                    p.path("name").asText(type + " policy"),
                    type,
                    p.path("enabled").asBoolean(true),
                    p.path("groups").size(),
                    settings);
            n++;
        }
        return n;
    }

    private void upsertSyncedAsset(String kind, String externalId, String name,
                                   String status, String meta) {
        if (externalId == null || externalId.isBlank()) {
            externalId = kind + "|" + (name == null ? UUID.randomUUID() : name);
        }
        EdrSyncedAssetEntity a = syncedAssetRepository
                .findByProviderAndKindAndExternalId("crowdstrike", kind, externalId)
                .orElseGet(EdrSyncedAssetEntity::new);
        if (a.getId() == null) a.setId(UUID.randomUUID());
        a.setProvider("crowdstrike");
        a.setKind(kind);
        a.setExternalId(externalId);
        a.setName(name == null ? externalId : name);
        a.setStatus(status);
        a.setMetadataJson(clip(meta, 4000));
        a.setSyncedAt(Instant.now());
        syncedAssetRepository.save(a);
    }

    private static String clip(String s, int max) {
        if (s == null) return "{}";
        return s.substring(0, Math.min(s.length(), max));
    }

    @Transactional
    public int groupIncidentsFromAlerts() {
        Map<String, List<EdrAlertEntity>> byHost = alertRepository.findByStatusOrderByCreatedAtDesc("open")
                .stream()
                .filter(a -> a.getHostname() != null && !a.getHostname().isBlank())
                .collect(Collectors.groupingBy(a -> a.getHostname().toLowerCase(Locale.ROOT)));
        int n = 0;
        for (Map.Entry<String, List<EdrAlertEntity>> e : byHost.entrySet()) {
            if (e.getValue().size() < 1) continue;
            String sev = e.getValue().stream()
                    .map(EdrAlertEntity::getSeverity)
                    .filter(s -> s != null)
                    .max((a, b) -> severityRank(a) - severityRank(b))
                    .orElse("MEDIUM");
            EdrIncidentEntity inc = upsertIncident(e.getValue().get(0).getProvider(),
                    "local|" + e.getKey(),
                    "Host incident cluster: " + e.getKey(),
                    sev.toUpperCase(Locale.ROOT),
                    "open",
                    e.getKey(),
                    e.getValue().size(),
                    e.getValue().stream().map(EdrAlertEntity::getTitle).limit(8).collect(Collectors.joining("; ")));
            for (EdrAlertEntity a : e.getValue()) {
                a.setIncidentId(inc.getId());
                // Enrich IOA fields when description looks like CS behaviors
                if (a.getIoaName() == null && a.getTitle() != null) {
                    a.setIoaName(a.getTitle());
                }
                if (a.getTactic() == null && a.getDescription() != null) {
                    String d = a.getDescription().toLowerCase(Locale.ROOT);
                    if (d.contains("credential")) a.setTactic("Credential Access");
                    else if (d.contains("ransomware") || d.contains("impact")) a.setTactic("Impact");
                    else if (d.contains("execution")) a.setTactic("Execution");
                    else if (d.contains("persistence")) a.setTactic("Persistence");
                    else a.setTactic("Detection");
                }
                alertRepository.save(a);
            }
            n++;
        }
        return n;
    }

    @Transactional
    public int extractIocsFromAlerts() {
        int n = 0;
        for (EdrAlertEntity a : alertRepository.findByStatusOrderByCreatedAtDesc("open")) {
            String blob = (a.getTitle() == null ? "" : a.getTitle()) + " "
                    + (a.getDescription() == null ? "" : a.getDescription());
            Matcher cve = CVE.matcher(blob);
            while (cve.find()) {
                upsertIoc(a.getProvider(), null, "cve", cve.group().toUpperCase(Locale.ROOT),
                        "detect", a.getSeverity(), "alert-extract");
                n++;
            }
            Matcher hash = HASH.matcher(blob);
            while (hash.find()) {
                upsertIoc(a.getProvider(), null, "sha256", hash.group().toLowerCase(Locale.ROOT),
                        "detect", a.getSeverity(), "alert-extract");
                n++;
            }
            Matcher ip = IPV4.matcher(blob);
            while (ip.find()) {
                String v = ip.group();
                if (v.startsWith("10.") || v.startsWith("192.168.") || v.startsWith("127.")) continue;
                upsertIoc(a.getProvider(), null, "ipv4", v, "detect", a.getSeverity(), "alert-extract");
                n++;
            }
        }
        return n;
    }

    private Map<String, Object> rtrCrowdStrike(String deviceId, String cmd) {
        Map<String, Object> r = new LinkedHashMap<>();
        CrowdStrikeApiClient.Config cfg = crowdStrikeApi.configFromEnv();
        if (!cfg.configured() || deviceId == null || deviceId.isBlank()) {
            r.put("mode", "local");
            r.put("accepted", true);
            r.put("message", "Credentials/device missing — audited locally");
            return r;
        }
        try {
            String body = "{\"device_id\":\"" + deviceId + "\",\"queue_offline\":true}";
            JsonNode session = crowdStrikeApi.post(cfg, "/real-time-response/entities/sessions/v1", body);
            String sessionId = session == null ? "" : session.path("resources").path(0).path("session_id").asText("");
            if (sessionId.isBlank()) {
                r.put("mode", "crowdstrike");
                r.put("accepted", false);
                r.put("message", "Could not open RTR session");
                return r;
            }
            String cmdBody = "{\"session_id\":\"" + sessionId + "\",\"base_command\":\""
                    + cmd + "\",\"command_string\":\"" + esc(cmd) + "\"}";
            JsonNode exec = crowdStrikeApi.post(cfg, "/real-time-response/entities/command/v1", cmdBody);
            r.put("mode", "crowdstrike");
            r.put("accepted", exec != null);
            r.put("sessionId", sessionId);
            r.put("response", exec == null ? "" : clip(exec.toString(), 500));
        } catch (Exception e) {
            r.put("mode", "error");
            r.put("error", e.getMessage());
            r.put("accepted", false);
        }
        return r;
    }

    private Map<String, Object> rtrDefender(String deviceId, String cmd) {
        Map<String, Object> r = new LinkedHashMap<>();
        String token = defenderToken();
        if (token.isBlank() || deviceId == null || deviceId.isBlank()) {
            r.put("mode", "local");
            r.put("accepted", true);
            r.put("message", "Credentials/device missing — audited locally");
            return r;
        }
        try {
            String body = "{\"Commands\":[{\"type\":\"RunScript\",\"params\":[{\"key\":\"ScriptName\",\"value\":\"VulnScanAllowlist\",\"keyValues\":[]}]}],\"Comment\":\"VulnScan RTR: "
                    + esc(cmd) + "\"}";
            // Live Response initiation — tenants vary; record attempt
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create("https://api.securitycenter.microsoft.com/api/machines/" + deviceId + "/runliveresponse"))
                    .timeout(Duration.ofSeconds(30))
                    .header("Authorization", "Bearer " + token)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            r.put("mode", "defender");
            r.put("httpStatus", resp.statusCode());
            r.put("accepted", resp.statusCode() < 400);
        } catch (Exception e) {
            r.put("mode", "error");
            r.put("error", e.getMessage());
            r.put("accepted", false);
        }
        return r;
    }

    private void upsertHostVuln(String provider, String hostname, String deviceId, String cve,
                                String severity, String product, boolean exploited) {
        if (cve == null || cve.isBlank()) return;
        HostVulnEntity v = hostVulnRepository.findByProviderAndHostnameAndCveId(provider, hostname, cve)
                .orElseGet(HostVulnEntity::new);
        if (v.getId() == null) {
            v.setId(UUID.randomUUID());
            v.setCreatedAt(Instant.now());
        }
        v.setProvider(provider);
        v.setHostname(hostname == null ? "unknown" : hostname);
        v.setDeviceId(deviceId);
        v.setCveId(cve.toUpperCase(Locale.ROOT));
        v.setSeverity(severity == null ? "MEDIUM" : severity);
        v.setProduct(product);
        v.setExploited(exploited);
        hostVulnRepository.save(v);
    }

    private EdrIncidentEntity upsertIncident(String provider, String externalId, String title, String severity,
                                             String status, String hostname, int alertCount, String summary) {
        EdrIncidentEntity i = (externalId == null || externalId.isBlank())
                ? new EdrIncidentEntity()
                : incidentRepository.findByProviderAndExternalId(provider, externalId).orElseGet(EdrIncidentEntity::new);
        if (i.getId() == null) {
            i.setId(UUID.randomUUID());
            i.setCreatedAt(Instant.now());
        }
        i.setProvider(provider);
        i.setExternalId(externalId);
        i.setTitle(title);
        i.setSeverity(severity);
        i.setStatus(status == null ? "open" : status.toLowerCase(Locale.ROOT));
        i.setHostname(hostname);
        i.setAlertCount(alertCount);
        if (summary != null) {
            i.setSummary(summary.substring(0, Math.min(summary.length(), 4000)));
        }
        i.setUpdatedAt(Instant.now());
        return incidentRepository.save(i);
    }

    private void upsertIoc(String provider, String externalId, String type, String value,
                           String action, String severity, String source) {
        if (value == null || value.isBlank()) return;
        EdrIocEntity i = iocRepository.findByProviderAndValue(provider, value).orElseGet(EdrIocEntity::new);
        if (i.getId() == null) {
            i.setId(UUID.randomUUID());
            i.setCreatedAt(Instant.now());
        }
        i.setProvider(provider);
        i.setExternalId(externalId);
        i.setIocType(type);
        i.setValue(value);
        i.setAction(action);
        i.setSeverity(severity == null ? "MEDIUM" : severity);
        i.setSource(source);
        iocRepository.save(i);
    }

    private void upsertPolicy(String provider, String externalId, String name, String type,
                              boolean enabled, int hosts, String settings) {
        EdrPolicyEntity p = (externalId == null)
                ? new EdrPolicyEntity()
                : policyRepository.findByProviderAndExternalId(provider, externalId).orElseGet(EdrPolicyEntity::new);
        if (p.getId() == null) p.setId(UUID.randomUUID());
        p.setProvider(provider);
        p.setExternalId(externalId);
        p.setName(name);
        p.setPolicyType(type);
        p.setEnabled(enabled);
        p.setAssignedHosts(hosts);
        if (settings != null) {
            p.setSettingsJson(settings.substring(0, Math.min(settings.length(), 4000)));
        }
        p.setSyncedAt(Instant.now());
        policyRepository.save(p);
    }

    private static String firstMachine(JsonNode incident) {
        JsonNode alerts = incident.path("alerts");
        if (alerts.isArray() && !alerts.isEmpty()) {
            return alerts.path(0).path("computerDnsName").asText("");
        }
        return "";
    }

    private static int severityRank(String s) {
        if (s == null) return 0;
        return switch (s.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> 4;
            case "HIGH" -> 3;
            case "MEDIUM" -> 2;
            case "LOW" -> 1;
            default -> 0;
        };
    }

    private static String mapCsSeverity(double score) {
        if (score >= 9) return "CRITICAL";
        if (score >= 7) return "HIGH";
        if (score >= 4) return "MEDIUM";
        return "LOW";
    }

    private static String mapCsSeverity(int score) {
        if (score >= 80) return "CRITICAL";
        if (score >= 50) return "HIGH";
        if (score >= 30) return "MEDIUM";
        return "LOW";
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

    private String env(String k) {
        return System.getenv().getOrDefault(k, "");
    }

    private static String enc(String s) {
        return java.net.URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
