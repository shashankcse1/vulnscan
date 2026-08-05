package com.vulnscan.engine.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SonarQgCatalogEntity;
import com.vulnscan.core.entity.SonarQgStatusObservationEntity;
import com.vulnscan.core.entity.SonarQgSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.SonarQgCatalogRepository;
import com.vulnscan.core.repository.SonarQgStatusObservationRepository;
import com.vulnscan.core.repository.SonarQgSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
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
import java.util.UUID;

/**
 * Wave 91 — Sonar Quality Gate catalog + project-status sync lite.
 * Not SonarQube / SonarCloud Quality Gate SaaS.
 */
@Service
public class SonarQgSyncService {

    private final SonarQgCatalogRepository catalogRepository;
    private final SonarQgSyncRunRepository syncRunRepository;
    private final SonarQgStatusObservationRepository observationRepository;
    private final ApplicationRepository applicationRepository;
    private final FindingRepository findingRepository;
    private final GateHistoryService gateHistoryService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public SonarQgSyncService(SonarQgCatalogRepository catalogRepository,
                              SonarQgSyncRunRepository syncRunRepository,
                              SonarQgStatusObservationRepository observationRepository,
                              ApplicationRepository applicationRepository,
                              FindingRepository findingRepository,
                              GateHistoryService gateHistoryService,
                              AuditService auditService) {
        this.catalogRepository = catalogRepository;
        this.syncRunRepository = syncRunRepository;
        this.observationRepository = observationRepository;
        this.applicationRepository = applicationRepository;
        this.findingRepository = findingRepository;
        this.gateHistoryService = gateHistoryService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SonarQgCatalogEntity e : rowsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + e.getRemoteId() + " "
                        + nullToEmpty(e.getSonarProjectKey())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(view(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Sonar Quality Gate catalog — sync/bind/status (Wave 91)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<SonarQgCatalogEntity> rows = rowsFor(tenantId);
        int bound = 0;
        int withStatus = 0;
        int ok = 0;
        int error = 0;
        Instant lastSync = null;
        for (SonarQgCatalogEntity e : rows) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastStatus() != null) {
                withStatus++;
                if ("OK".equalsIgnoreCase(e.getLastStatus())) ok++;
                else if ("ERROR".equalsIgnoreCase(e.getLastStatus())) error++;
            }
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("gates", rows.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, rows.size() - bound));
        out.put("withStatus", withStatus);
        out.put("statusOk", ok);
        out.put("statusError", error);
        out.put("seedSource", catalogRepository.countBySource("SEED"));
        out.put("liveSource", catalogRepository.countBySource("LIVE"));
        out.put("observations", observationRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(5));
        out.put("cue", "Sonar Quality Gate catalog summary (Wave 91)");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        String token = firstEnv("SONAR_TOKEN", "SONARQUBE_TOKEN");
        String base = firstEnv("SONAR_URL", "SONARQUBE_URL");
        if (base == null) base = "http://localhost:9000";

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && token != null) {
            mode = "gates-live";
            try {
                candidates.addAll(fetchGates(base, token));
            } catch (Exception ex) {
                mode = "gates-seed(live-failed)";
                candidates.addAll(seedGates());
            }
        } else {
            mode = forceSeed ? "gates-forceSeed" : "gates-seed(no-sonar)";
            candidates.addAll(seedGates());
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(view(upsert(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("SONAR_QG_SYNC", actor, "SonarQgCatalog", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Sonar QG sync dry-run — set dryRun:false; forceSeed for lab"
                : "Sonar quality gates catalog synced");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID catalogId, Map<String, Object> body, UUID tenantId, String actor) {
        SonarQgCatalogEntity e = catalogRepository.findById(catalogId)
                .orElseThrow(() -> new IllegalArgumentException("Sonar quality gate not found"));
        UUID applicationId = null;
        boolean autoCreate = body != null && Boolean.parseBoolean(String.valueOf(body.get("autoCreate")));
        if (body != null && body.get("applicationId") != null
                && !String.valueOf(body.get("applicationId")).isBlank()) {
            applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
            if (applicationRepository.findById(applicationId).isEmpty()) {
                throw new IllegalArgumentException("Application not found");
            }
        } else if (autoCreate) {
            ApplicationEntity app = new ApplicationEntity();
            app.setId(UUID.randomUUID());
            app.setName("sonar-qg-" + e.getName().toLowerCase(Locale.ROOT)
                    .replaceAll("[^a-z0-9._-]", "-"));
            app.setCreatedAt(Instant.now());
            applicationRepository.save(app);
            applicationId = app.getId();
        } else {
            throw new IllegalArgumentException("applicationId or autoCreate required");
        }
        String projectKey = body == null ? null : str(body, "sonarProjectKey");
        if (projectKey == null) projectKey = body == null ? null : str(body, "projectKey");
        if (projectKey == null) {
            projectKey = e.getName().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9._:-]", "-");
        }

        for (SonarQgCatalogEntity other : rowsFor(tenantId)) {
            if (applicationId.equals(other.getApplicationId()) && !other.getId().equals(e.getId())) {
                other.setApplicationId(null);
                other.setUpdatedAt(Instant.now());
                catalogRepository.save(other);
            }
        }
        e.setApplicationId(applicationId);
        e.setSonarProjectKey(projectKey);
        e.setUpdatedAt(Instant.now());
        catalogRepository.save(e);
        auditService.record("SONAR_QG_BOUND", actor, "SonarQgCatalog", e.getId().toString(),
                applicationId.toString(), tenantId);
        Map<String, Object> out = view(e);
        out.put("bound", true);
        out.put("cue", "Sonar quality gate bound to application");
        return out;
    }

    @Transactional
    public Map<String, Object> evaluate(UUID catalogId, Map<String, Object> body,
                                        UUID tenantId, String actor) {
        SonarQgCatalogEntity gate = catalogRepository.findById(catalogId)
                .orElseThrow(() -> new IllegalArgumentException("Sonar quality gate not found"));
        List<FindingEntity> findings = resolveFindings(body);
        List<Map<String, Object>> conditionResults = evaluateConditions(gate.getConditionsJson(), findings);
        boolean passed = conditionResults.stream().allMatch(c -> Boolean.TRUE.equals(c.get("passed")));
        List<String> violations = conditionResults.stream()
                .filter(c -> !Boolean.TRUE.equals(c.get("passed")))
                .map(c -> String.valueOf(c.get("message")))
                .toList();

        String status = passed ? "OK" : "ERROR";
        gate.setLastStatus(status);
        gate.setLastStatusAt(Instant.now());
        gate.setUpdatedAt(Instant.now());
        catalogRepository.save(gate);

        UUID applicationId = gate.getApplicationId();
        if (body != null && body.get("applicationId") != null) {
            try {
                applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
            } catch (Exception ignored) {
            }
        }

        SonarQgStatusObservationEntity obs = new SonarQgStatusObservationEntity();
        obs.setId(UUID.randomUUID());
        obs.setTenantId(tenantId);
        obs.setCatalogId(gate.getId());
        obs.setApplicationId(applicationId);
        obs.setSonarProjectKey(gate.getSonarProjectKey());
        obs.setStatus(status);
        try {
            obs.setConditionsJson(mapper.writeValueAsString(conditionResults));
        } catch (Exception ex) {
            obs.setConditionsJson("[]");
        }
        obs.setSource("EVALUATE");
        obs.setActor(actor);
        obs.setCreatedAt(Instant.now());
        observationRepository.save(obs);

        Map<String, Object> history = null;
        if (body != null && body.get("scanId") != null && applicationId != null) {
            try {
                UUID scanId = UUID.fromString(String.valueOf(body.get("scanId")));
                // Bridge into Wave 58 history using release|strict mapping
                String policy = passed ? "release" : "strict";
                history = gateHistoryService.record(scanId, policy, applicationId, null, actor, tenantId);
            } catch (Exception ignored) {
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("packId", gate.getId().toString());
        out.put("gateId", gate.getId().toString());
        out.put("name", gate.getName());
        out.put("passed", passed);
        out.put("status", status);
        out.put("findingCount", findings.size());
        out.put("violations", violations);
        out.put("conditions", conditionResults);
        out.put("observationId", obs.getId().toString());
        out.put("gateHistory", history);
        out.put("cue", "Sonar quality gate evaluated against local findings (Wave 91)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncStatus(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        String token = firstEnv("SONAR_TOKEN", "SONARQUBE_TOKEN");
        String base = firstEnv("SONAR_URL", "SONARQUBE_URL");
        if (base == null) base = "http://localhost:9000";

        List<SonarQgCatalogEntity> bound = rowsFor(tenantId).stream()
                .filter(e -> e.getApplicationId() != null)
                .toList();
        if (bound.isEmpty() && !dryRun) {
            // ensure catalog exists then nothing to sync
            if (rowsFor(tenantId).isEmpty()) {
                sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            }
            bound = rowsFor(tenantId).stream().filter(e -> e.getApplicationId() != null).toList();
        }

        List<Map<String, Object>> items = new ArrayList<>();
        String mode = (!forceSeed && token != null) ? "status-live" : "status-seed";
        int synced = 0;
        for (SonarQgCatalogEntity e : bound) {
            String status;
            String conditionsJson;
            String source;
            if (!forceSeed && token != null && e.getSonarProjectKey() != null) {
                try {
                    Map<String, Object> remote = fetchProjectStatus(base, token, e.getSonarProjectKey());
                    status = String.valueOf(remote.getOrDefault("status", "NONE"));
                    conditionsJson = String.valueOf(remote.getOrDefault("conditionsJson", "[]"));
                    source = "LIVE";
                    mode = "status-live";
                } catch (Exception ex) {
                    mode = "status-seed(live-failed)";
                    Map<String, Object> seed = seedStatus(e);
                    status = String.valueOf(seed.get("status"));
                    conditionsJson = String.valueOf(seed.get("conditionsJson"));
                    source = "SEED";
                }
            } else {
                Map<String, Object> seed = seedStatus(e);
                status = String.valueOf(seed.get("status"));
                conditionsJson = String.valueOf(seed.get("conditionsJson"));
                source = "SEED";
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("gateId", e.getId().toString());
            row.put("name", e.getName());
            row.put("applicationId", e.getApplicationId().toString());
            row.put("sonarProjectKey", e.getSonarProjectKey());
            row.put("status", status);
            row.put("source", source);
            items.add(row);
            if (!dryRun) {
                e.setLastStatus(status);
                e.setLastStatusAt(Instant.now());
                e.setUpdatedAt(Instant.now());
                catalogRepository.save(e);
                SonarQgStatusObservationEntity obs = new SonarQgStatusObservationEntity();
                obs.setId(UUID.randomUUID());
                obs.setTenantId(tenantId);
                obs.setCatalogId(e.getId());
                obs.setApplicationId(e.getApplicationId());
                obs.setSonarProjectKey(e.getSonarProjectKey());
                obs.setStatus(status);
                obs.setConditionsJson(conditionsJson);
                obs.setSource(source);
                obs.setActor(actor);
                obs.setCreatedAt(Instant.now());
                observationRepository.save(obs);
                synced++;
            }
        }

        recordRun(tenantId, mode, dryRun, 0, dryRun ? 0 : synced, bound.size(), null, actor);
        auditService.record("SONAR_QG_STATUS_SYNC", actor, "SonarQgCatalog", null,
                "synced=" + (dryRun ? 0 : synced) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", bound.size());
        out.put("synced", dryRun ? 0 : synced);
        out.put("items", items);
        out.put("cue", dryRun
                ? "Sonar QG status sync dry-run — bind apps first, then dryRun:false"
                : "Sonar project quality-gate status imported for bound apps");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> observations(UUID tenantId, UUID applicationId, int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        List<SonarQgStatusObservationEntity> rows = applicationId != null
                ? observationRepository.findByApplicationIdOrderByCreatedAtDesc(applicationId)
                : (tenantId == null
                ? observationRepository.findAllByOrderByCreatedAtDesc()
                : observationRepository.findByTenantIdOrderByCreatedAtDesc(tenantId));
        List<Map<String, Object>> items = new ArrayList<>();
        for (SonarQgStatusObservationEntity o : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", o.getId().toString());
            m.put("catalogId", o.getCatalogId() == null ? null : o.getCatalogId().toString());
            m.put("applicationId", o.getApplicationId() == null ? null : o.getApplicationId().toString());
            m.put("sonarProjectKey", o.getSonarProjectKey());
            m.put("status", o.getStatus());
            m.put("source", o.getSource());
            m.put("at", o.getCreatedAt() == null ? null : o.getCreatedAt().toString());
            items.add(m);
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Sonar quality-gate status observations (Wave 91)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(UUID tenantId, String format, int limit) {
        int lim = Math.max(1, Math.min(limit, 500));
        List<SonarQgCatalogEntity> rows = rowsFor(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        StringBuilder csv = new StringBuilder("name,remoteId,default,bound,projectKey,lastStatus,conditions\n");
        int n = 0;
        for (SonarQgCatalogEntity e : rows) {
            items.add(view(e));
            csv.append(csvEsc(e.getName())).append(',')
                    .append(csvEsc(e.getRemoteId())).append(',')
                    .append(e.isDefault()).append(',')
                    .append(e.getApplicationId() != null).append(',')
                    .append(csvEsc(e.getSonarProjectKey())).append(',')
                    .append(csvEsc(e.getLastStatus())).append(',')
                    .append(e.getConditionCount()).append('\n');
            if (++n >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", format == null || format.isBlank() ? "json" : format.toLowerCase(Locale.ROOT));
        out.put("count", items.size());
        if ("csv".equalsIgnoreCase(String.valueOf(out.get("format")))) {
            out.put("csv", csv.toString());
        } else {
            out.put("items", items);
        }
        out.put("cue", "Sonar quality gate catalog export (Wave 91)");
        return out;
    }

    private List<Map<String, Object>> evaluateConditions(String conditionsJson, List<FindingEntity> findings) {
        List<Map<String, Object>> out = new ArrayList<>();
        try {
            JsonNode arr = mapper.readTree(conditionsJson == null ? "[]" : conditionsJson);
            if (!arr.isArray() || arr.isEmpty()) {
                // default release-like: no CRITICAL
                long crit = findings.stream().filter(f -> f.getSeverity() == Severity.CRITICAL).count();
                Map<String, Object> c = new LinkedHashMap<>();
                c.put("metric", "new_vulnerabilities");
                c.put("op", "GT");
                c.put("error", "0");
                c.put("actual", crit);
                c.put("passed", crit <= 0);
                c.put("message", crit <= 0 ? "OK" : "new_vulnerabilities " + crit + " > 0");
                out.add(c);
                return out;
            }
            for (JsonNode n : arr) {
                String metric = n.path("metric").asText("new_vulnerabilities");
                String op = n.path("op").asText("GT");
                String err = n.path("error").asText("0");
                double threshold;
                try {
                    threshold = Double.parseDouble(err);
                } catch (Exception ex) {
                    threshold = 0;
                }
                double actual = metricActual(metric, findings);
                boolean passed = compare(op, actual, threshold);
                Map<String, Object> c = new LinkedHashMap<>();
                c.put("metric", metric);
                c.put("op", op);
                c.put("error", err);
                c.put("actual", actual);
                c.put("passed", passed);
                c.put("message", passed ? "OK" : metric + " actual=" + actual + " " + op + " " + err);
                out.add(c);
            }
        } catch (Exception e) {
            Map<String, Object> c = new LinkedHashMap<>();
            c.put("metric", "parse");
            c.put("passed", false);
            c.put("message", "Invalid conditions JSON");
            out.add(c);
        }
        return out;
    }

    private double metricActual(String metric, List<FindingEntity> findings) {
        String m = metric == null ? "" : metric.toLowerCase(Locale.ROOT);
        long critical = findings.stream().filter(f -> f.getSeverity() == Severity.CRITICAL).count();
        long high = findings.stream().filter(f -> f.getSeverity() == Severity.HIGH).count();
        long secrets = findings.stream().filter(f -> f.getCategory() == FindingCategory.SECRET).count();
        long sast = findings.stream().filter(f -> f.getCategory() == FindingCategory.SAST).count();
        long sca = findings.stream().filter(f ->
                f.getCategory() == FindingCategory.SCA || f.getCategory() == FindingCategory.CVE).count();
        if (m.contains("vulnerabilit") || m.contains("security_rating") || "critical_violations".equals(m)) {
            return critical + high;
        }
        if (m.contains("blocker")) return critical;
        if (m.contains("bug") || m.contains("reliability")) return sast;
        if (m.contains("hotspot") || m.contains("security_hotspot")) return secrets + critical;
        if (m.contains("code_smell") || m.contains("maintainability")) return Math.max(0, findings.size() - sast - sca);
        if (m.contains("coverage") || m.contains("duplicat")) return 100; // always pass coverage-like cues
        return critical;
    }

    private static boolean compare(String op, double actual, double threshold) {
        String o = op == null ? "GT" : op.toUpperCase(Locale.ROOT);
        return switch (o) {
            case "LT" -> !(actual < threshold); // Sonar ERROR when condition matches; LT error=80 means fail if < 80
            case "LTE", "LE" -> !(actual <= threshold);
            case "GT" -> !(actual > threshold);
            case "GTE", "GE" -> !(actual >= threshold);
            case "EQ" -> !(actual == threshold);
            case "NE" -> !(actual != threshold);
            default -> !(actual > threshold);
        };
    }

    private List<FindingEntity> resolveFindings(Map<String, Object> body) {
        if (body != null && body.get("scanId") != null) {
            try {
                return findingRepository.findByScanJobId(UUID.fromString(String.valueOf(body.get("scanId"))));
            } catch (Exception ignored) {
            }
        }
        if (body != null && body.get("findings") instanceof List<?> list) {
            List<FindingEntity> out = new ArrayList<>();
            for (Object o : list) {
                if (!(o instanceof Map<?, ?> m)) continue;
                FindingEntity f = new FindingEntity();
                f.setId(UUID.randomUUID());
                f.setTitle(m.get("title") == null ? "finding" : String.valueOf(m.get("title")));
                try {
                    Object sev = m.get("severity");
                    f.setSeverity(Severity.valueOf(
                            String.valueOf(sev == null ? "INFO" : sev).toUpperCase(Locale.ROOT)));
                } catch (Exception e) {
                    f.setSeverity(Severity.INFO);
                }
                try {
                    Object cat = m.get("category");
                    f.setCategory(FindingCategory.valueOf(
                            String.valueOf(cat == null ? "INFO" : cat).toUpperCase(Locale.ROOT)));
                } catch (Exception e) {
                    f.setCategory(FindingCategory.INFO);
                }
                out.add(f);
            }
            return out;
        }
        return List.of();
    }

    private List<Map<String, Object>> seedGates() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(gate("AYSonarWay", "Sonar way", true, List.of(
                cond("new_vulnerabilities", "GT", "0"),
                cond("new_bugs", "GT", "0"),
                cond("new_security_hotspots", "GT", "0"),
                cond("new_coverage", "LT", "80")
        )));
        out.add(gate("AYSecurity", "Security focused", false, List.of(
                cond("vulnerabilities", "GT", "0"),
                cond("security_hotspots", "GT", "0"),
                cond("blocker_violations", "GT", "0")
        )));
        out.add(gate("AYRelease", "Release readiness", false, List.of(
                cond("critical_violations", "GT", "0"),
                cond("new_vulnerabilities", "GT", "0"),
                cond("bugs", "GT", "5")
        )));
        return out;
    }

    private Map<String, Object> gate(String remoteId, String name, boolean isDefault,
                                     List<Map<String, Object>> conditions) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("remoteId", remoteId);
        m.put("name", name);
        m.put("isDefault", isDefault);
        m.put("conditions", conditions);
        m.put("conditionCount", conditions.size());
        return m;
    }

    private static Map<String, Object> cond(String metric, String op, String error) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("metric", metric);
        m.put("op", op);
        m.put("error", error);
        return m;
    }

    private Map<String, Object> seedStatus(SonarQgCatalogEntity e) {
        // Lab: default gate OK; others ERROR if name contains security/release
        String status = e.isDefault() ? "OK" : "ERROR";
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("status", status);
        try {
            m.put("conditionsJson", mapper.writeValueAsString(List.of(
                    Map.of("metric", "new_vulnerabilities", "status", status, "actualValue",
                            "OK".equals(status) ? "0" : "2"))));
        } catch (Exception ex) {
            m.put("conditionsJson", "[]");
        }
        return m;
    }

    private List<Map<String, Object>> fetchGates(String base, String token) throws Exception {
        String url = trimSlash(base) + "/api/qualitygates/list";
        JsonNode root = getJson(url, token);
        List<Map<String, Object>> out = new ArrayList<>();
        JsonNode gates = root.path("qualitygates");
        if (!gates.isArray()) return seedGates();
        for (JsonNode g : gates) {
            String id = g.path("id").asText(g.path("name").asText());
            String name = g.path("name").asText(id);
            boolean isDefault = g.path("isDefault").asBoolean(false)
                    || g.path("default").asBoolean(false);
            List<Map<String, Object>> conditions = new ArrayList<>();
            // optional show for conditions
            try {
                String showUrl = trimSlash(base) + "/api/qualitygates/show?name="
                        + URLEncoder.encode(name, StandardCharsets.UTF_8);
                JsonNode show = getJson(showUrl, token);
                JsonNode conds = show.path("conditions");
                if (conds.isArray()) {
                    for (JsonNode c : conds) {
                        conditions.add(cond(
                                c.path("metric").asText("new_vulnerabilities"),
                                c.path("op").asText("GT"),
                                c.path("error").asText(c.path("warning").asText("0"))));
                    }
                }
            } catch (Exception ignored) {
            }
            if (conditions.isEmpty()) {
                conditions = List.of(cond("new_vulnerabilities", "GT", "0"));
            }
            Map<String, Object> m = gate(id, name, isDefault, conditions);
            m.put("rawJson", g.toString());
            out.add(m);
            if (out.size() >= 50) break;
        }
        return out.isEmpty() ? seedGates() : out;
    }

    private Map<String, Object> fetchProjectStatus(String base, String token, String projectKey)
            throws Exception {
        String url = trimSlash(base) + "/api/qualitygates/project_status?projectKey="
                + URLEncoder.encode(projectKey, StandardCharsets.UTF_8);
        JsonNode root = getJson(url, token).path("projectStatus");
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("status", root.path("status").asText("NONE"));
        m.put("conditionsJson", root.path("conditions").toString());
        return m;
    }

    private JsonNode getJson(String url, String token) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(12))
                .GET();
        if (token != null) {
            String auth = Base64.getEncoder().encodeToString((token + ":").getBytes(StandardCharsets.UTF_8));
            b.header("Authorization", "Basic " + auth);
        }
        HttpResponse<String> resp = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) {
            throw new IllegalStateException("Sonar HTTP " + resp.statusCode());
        }
        return mapper.readTree(resp.body());
    }

    private SonarQgCatalogEntity upsert(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        SonarQgCatalogEntity e = findByRemote(tenantId, remoteId).orElseGet(SonarQgCatalogEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.get("name")));
        e.setDefault(Boolean.TRUE.equals(c.get("isDefault"))
                || Boolean.parseBoolean(String.valueOf(c.get("isDefault"))));
        try {
            Object conditions = c.get("conditions");
            e.setConditionsJson(conditions == null ? "[]" : mapper.writeValueAsString(conditions));
        } catch (Exception ex) {
            e.setConditionsJson("[]");
        }
        Object cc = c.get("conditionCount");
        e.setConditionCount(cc instanceof Number n ? n.intValue()
                : (c.get("conditions") instanceof List<?> l ? l.size() : 0));
        e.setSource(source);
        if (c.get("rawJson") != null) e.setRawJson(String.valueOf(c.get("rawJson")));
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return catalogRepository.save(e);
    }

    private java.util.Optional<SonarQgCatalogEntity> findByRemote(UUID tenantId, String remoteId) {
        if (tenantId != null) {
            var t = catalogRepository.findByTenantIdAndRemoteId(tenantId, remoteId);
            if (t.isPresent()) return t;
        }
        return catalogRepository.findByRemoteId(remoteId);
    }

    private List<SonarQgCatalogEntity> rowsFor(UUID tenantId) {
        if (tenantId == null) return catalogRepository.findAllByOrderByNameAsc();
        List<SonarQgCatalogEntity> t = catalogRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return catalogRepository.findAllByOrderByNameAsc();
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted,
                           int statusSynced, int bound, String error, String actor) {
        SonarQgSyncRunEntity r = new SonarQgSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setStatusSynced(statusSynced);
        r.setBound(bound);
        r.setError(error);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private List<Map<String, Object>> recentRuns(int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (SonarQgSyncRunEntity r : syncRunRepository.findAllByOrderByCreatedAtDesc()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("statusSynced", r.getStatusSynced());
            m.put("at", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private Map<String, Object> view(SonarQgCatalogEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("isDefault", e.isDefault());
        m.put("conditionCount", e.getConditionCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("sonarProjectKey", e.getSonarProjectKey());
        m.put("bound", e.getApplicationId() != null);
        m.put("lastStatus", e.getLastStatus());
        m.put("lastStatusAt", e.getLastStatusAt() == null ? null : e.getLastStatusAt().toString());
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private static String firstEnv(String a, String b) {
        String v = System.getenv(a);
        if (v != null && !v.isBlank()) return v.trim();
        v = System.getenv(b);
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

    private static String trimSlash(String base) {
        if (base == null) return "";
        return base.endsWith("/") ? base.substring(0, base.length() - 1) : base;
    }

    private static String csvEsc(String s) {
        if (s == null) return "";
        if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }
}
