package com.vulnscan.engine.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.SonarQgCatalogEntity;
import com.vulnscan.core.entity.SonarQgRefBindingEntity;
import com.vulnscan.core.entity.SonarQgRefObservationEntity;
import com.vulnscan.core.entity.SonarQgSyncRunEntity;
import com.vulnscan.core.repository.SonarQgCatalogRepository;
import com.vulnscan.core.repository.SonarQgRefBindingRepository;
import com.vulnscan.core.repository.SonarQgRefObservationRepository;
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
 * Wave 94 — Sonar Quality Gate branch/PR ref-status control-plane lite.
 * Not SonarQube branch/PR administration, webhooks, or Enterprise Edition SaaS.
 */
@Service
public class SonarQgRefStatusService {

    private final SonarQgCatalogRepository catalogRepository;
    private final SonarQgRefBindingRepository bindingRepository;
    private final SonarQgRefObservationRepository observationRepository;
    private final SonarQgSyncRunRepository syncRunRepository;
    private final SonarQgSyncService sonarQgSyncService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public SonarQgRefStatusService(SonarQgCatalogRepository catalogRepository,
                                   SonarQgRefBindingRepository bindingRepository,
                                   SonarQgRefObservationRepository observationRepository,
                                   SonarQgSyncRunRepository syncRunRepository,
                                   SonarQgSyncService sonarQgSyncService,
                                   AuditService auditService) {
        this.catalogRepository = catalogRepository;
        this.bindingRepository = bindingRepository;
        this.observationRepository = observationRepository;
        this.syncRunRepository = syncRunRepository;
        this.sonarQgSyncService = sonarQgSyncService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listRefs(UUID tenantId, String refType, String q, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String type = normalizeRefType(refType, false);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SonarQgRefBindingEntity b : bindingsFor(tenantId)) {
            if (!b.isEnabled()) continue;
            if (type != null && !type.equals(b.getRefType())) continue;
            if (needle != null) {
                String hay = (b.getRefName() + " " + b.getSonarProjectKey() + " "
                        + b.getRefType()).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(viewBinding(b));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Sonar QG branch/PR ref bindings (Wave 94)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<SonarQgRefBindingEntity> bindings = bindingsFor(tenantId);
        int branch = 0;
        int pr = 0;
        int ok = 0;
        int error = 0;
        int withStatus = 0;
        for (SonarQgRefBindingEntity b : bindings) {
            if ("BRANCH".equals(b.getRefType())) branch++;
            if ("PULL_REQUEST".equals(b.getRefType())) pr++;
            if (b.getLastStatus() != null) {
                withStatus++;
                if ("OK".equalsIgnoreCase(b.getLastStatus())) ok++;
                else if ("ERROR".equalsIgnoreCase(b.getLastStatus())) error++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("bindings", bindings.size());
        out.put("branch", branch);
        out.put("pullRequest", pr);
        out.put("withStatus", withStatus);
        out.put("statusOk", ok);
        out.put("statusError", error);
        out.put("observations", observationRepository.count());
        out.put("cue", "Sonar QG ref-status summary (Wave 94)");
        return out;
    }

    @Transactional
    public Map<String, Object> bindRef(UUID catalogId, Map<String, Object> body,
                                       UUID tenantId, String actor) {
        SonarQgCatalogEntity gate = catalogRepository.findById(catalogId)
                .orElseThrow(() -> new IllegalArgumentException("Sonar quality gate not found"));
        if (body == null) throw new IllegalArgumentException("body required");
        String refType = normalizeRefType(str(body, "refType"), true);
        String refName = str(body, "refName");
        if (refName == null) refName = str(body, "branch");
        if (refName == null) refName = str(body, "pullRequest");
        if (refName == null || refName.isBlank()) {
            throw new IllegalArgumentException("refName is required");
        }
        String projectKey = str(body, "sonarProjectKey");
        if (projectKey == null) projectKey = str(body, "projectKey");
        if (projectKey == null) projectKey = gate.getSonarProjectKey();
        if (projectKey == null || projectKey.isBlank()) {
            projectKey = gate.getName().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9._:-]", "-");
        }
        UUID applicationId = gate.getApplicationId();
        if (body.get("applicationId") != null && !String.valueOf(body.get("applicationId")).isBlank()) {
            applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
        }

        SonarQgRefBindingEntity b = bindingRepository
                .findByTenantIdAndCatalogIdAndSonarProjectKeyAndRefTypeAndRefName(
                        tenantId, catalogId, projectKey, refType, refName.trim())
                .orElseGet(SonarQgRefBindingEntity::new);
        if (b.getId() == null) {
            b.setId(UUID.randomUUID());
            b.setCreatedAt(Instant.now());
        }
        b.setTenantId(tenantId);
        b.setCatalogId(catalogId);
        b.setApplicationId(applicationId);
        b.setSonarProjectKey(projectKey);
        b.setRefType(refType);
        b.setRefName(refName.trim());
        b.setEnabled(true);
        b.setUpdatedAt(Instant.now());
        bindingRepository.save(b);

        auditService.record("SONAR_QG_REF_BOUND", actor, "SonarQgRefBinding", b.getId().toString(),
                refType + ":" + refName, tenantId);
        Map<String, Object> out = viewBinding(b);
        out.put("gateName", gate.getName());
        out.put("cue", "Sonar QG ref bound (" + refType + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> syncRefs(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        // Ensure catalog exists for lab
        if (bindingsFor(tenantId).isEmpty() && forceSeed && !dryRun) {
            sonarQgSyncService.sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            List<SonarQgCatalogEntity> gates = catalogRepository.findAllByOrderByNameAsc();
            if (!gates.isEmpty()) {
                SonarQgCatalogEntity g = gates.get(0);
                if (g.getApplicationId() == null) {
                    sonarQgSyncService.bind(g.getId(), Map.of("autoCreate", true,
                            "sonarProjectKey", "wave94-demo"), tenantId, actor);
                    g = catalogRepository.findById(g.getId()).orElse(g);
                }
                String pk = g.getSonarProjectKey() == null ? "wave94-demo" : g.getSonarProjectKey();
                Map<String, Object> branch = new LinkedHashMap<>();
                branch.put("refType", "BRANCH");
                branch.put("refName", "main");
                branch.put("sonarProjectKey", pk);
                if (g.getApplicationId() != null) branch.put("applicationId", g.getApplicationId().toString());
                bindRef(g.getId(), branch, tenantId, actor);
                Map<String, Object> pr = new LinkedHashMap<>();
                pr.put("refType", "PULL_REQUEST");
                pr.put("refName", "42");
                pr.put("sonarProjectKey", pk);
                if (g.getApplicationId() != null) pr.put("applicationId", g.getApplicationId().toString());
                bindRef(g.getId(), pr, tenantId, actor);
            }
        }

        String token = firstEnv("SONAR_TOKEN", "SONARQUBE_TOKEN");
        String base = firstEnv("SONAR_URL", "SONARQUBE_URL");
        if (base == null) base = "http://localhost:9000";

        List<SonarQgRefBindingEntity> bindings = bindingsFor(tenantId).stream()
                .filter(SonarQgRefBindingEntity::isEnabled).toList();
        List<Map<String, Object>> items = new ArrayList<>();
        String mode = (!forceSeed && token != null) ? "refs-live" : "refs-forceSeed";
        int synced = 0;

        for (SonarQgRefBindingEntity b : bindings) {
            String status;
            String conditionsJson;
            String analysisCue;
            String source;
            if (!forceSeed && token != null) {
                try {
                    Map<String, Object> remote = fetchRefStatus(base, token, b);
                    status = String.valueOf(remote.getOrDefault("status", "NONE"));
                    conditionsJson = String.valueOf(remote.getOrDefault("conditionsJson", "[]"));
                    analysisCue = remote.get("analysisCue") == null ? null
                            : String.valueOf(remote.get("analysisCue"));
                    source = "LIVE";
                    mode = "refs-live";
                } catch (Exception ex) {
                    mode = "refs-seed(live-failed)";
                    Map<String, Object> seed = seedStatus(b);
                    status = String.valueOf(seed.get("status"));
                    conditionsJson = String.valueOf(seed.get("conditionsJson"));
                    analysisCue = String.valueOf(seed.get("analysisCue"));
                    source = "SEED";
                }
            } else {
                Map<String, Object> seed = seedStatus(b);
                status = String.valueOf(seed.get("status"));
                conditionsJson = String.valueOf(seed.get("conditionsJson"));
                analysisCue = String.valueOf(seed.get("analysisCue"));
                source = "SEED";
            }

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("bindingId", b.getId().toString());
            row.put("refType", b.getRefType());
            row.put("refName", b.getRefName());
            row.put("status", status);
            row.put("source", source);
            items.add(row);

            if (!dryRun) {
                b.setLastStatus(status);
                b.setLastStatusAt(Instant.now());
                b.setUpdatedAt(Instant.now());
                bindingRepository.save(b);
                persistObservation(tenantId, b, status, conditionsJson, analysisCue, source, actor);
                synced++;
            }
        }

        recordRun(tenantId, mode, dryRun, 0, dryRun ? 0 : synced, actor);
        auditService.record("SONAR_QG_REF_STATUS_SYNC", actor, "SonarQgRefBinding", null,
                "synced=" + (dryRun ? 0 : synced) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", bindings.size());
        out.put("synced", dryRun ? 0 : synced);
        out.put("items", items);
        out.put("cue", dryRun
                ? "Sonar QG ref status dry-run — set dryRun:false"
                : "Sonar QG branch/PR ref statuses synced (Wave 94)");
        return out;
    }

    @Transactional
    public Map<String, Object> evaluateRef(UUID catalogId, Map<String, Object> body,
                                           UUID tenantId, String actor) {
        if (body == null) throw new IllegalArgumentException("body required");
        String refType = normalizeRefType(str(body, "refType"), true);
        String refName = str(body, "refName");
        if (refName == null) throw new IllegalArgumentException("refName is required");

        // Ensure binding exists
        Map<String, Object> bindBody = new LinkedHashMap<>(body);
        bindBody.putIfAbsent("refType", refType);
        bindBody.putIfAbsent("refName", refName);
        Map<String, Object> bound = bindRef(catalogId, bindBody, tenantId, actor);
        UUID bindingId = UUID.fromString(String.valueOf(bound.get("id")));
        SonarQgRefBindingEntity b = bindingRepository.findById(bindingId)
                .orElseThrow(() -> new IllegalArgumentException("Ref binding not found"));

        Map<String, Object> eval = sonarQgSyncService.evaluate(catalogId, body, tenantId, actor);
        String status = Boolean.TRUE.equals(eval.get("passed")) ? "OK" : "ERROR";
        String conditionsJson;
        try {
            conditionsJson = mapper.writeValueAsString(eval.getOrDefault("conditions", List.of()));
        } catch (Exception e) {
            conditionsJson = "[]";
        }
        b.setLastStatus(status);
        b.setLastStatusAt(Instant.now());
        b.setUpdatedAt(Instant.now());
        bindingRepository.save(b);
        SonarQgRefObservationEntity obs = persistObservation(tenantId, b, status, conditionsJson,
                "local-evaluate", "EVALUATE", actor);

        Map<String, Object> out = new LinkedHashMap<>(eval);
        out.put("bindingId", b.getId().toString());
        out.put("refType", b.getRefType());
        out.put("refName", b.getRefName());
        out.put("status", status);
        out.put("observationId", obs.getId().toString());
        out.put("cue", "Sonar QG ref evaluated against local findings (Wave 94)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> observations(UUID tenantId, String refType, int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        String type = normalizeRefType(refType, false);
        List<SonarQgRefObservationEntity> rows = tenantId == null
                ? observationRepository.findAllByOrderByCreatedAtDesc()
                : observationRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (rows.isEmpty()) rows = observationRepository.findAllByOrderByCreatedAtDesc();
        List<Map<String, Object>> items = new ArrayList<>();
        for (SonarQgRefObservationEntity o : rows) {
            if (type != null && !type.equals(o.getRefType())) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", o.getId().toString());
            m.put("bindingId", o.getBindingId() == null ? null : o.getBindingId().toString());
            m.put("refType", o.getRefType());
            m.put("refName", o.getRefName());
            m.put("status", o.getStatus());
            m.put("source", o.getSource());
            m.put("analysisCue", o.getAnalysisCue());
            m.put("at", o.getCreatedAt() == null ? null : o.getCreatedAt().toString());
            items.add(m);
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Sonar QG ref-status observations (Wave 94)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(UUID tenantId, String format, int limit) {
        int lim = Math.max(1, Math.min(limit, 500));
        StringBuilder csv = new StringBuilder(
                "refType,refName,projectKey,status,enabled,gateId,applicationId\n");
        List<Map<String, Object>> items = new ArrayList<>();
        int n = 0;
        for (SonarQgRefBindingEntity b : bindingsFor(tenantId)) {
            items.add(viewBinding(b));
            csv.append(csvEsc(b.getRefType())).append(',')
                    .append(csvEsc(b.getRefName())).append(',')
                    .append(csvEsc(b.getSonarProjectKey())).append(',')
                    .append(csvEsc(b.getLastStatus())).append(',')
                    .append(b.isEnabled()).append(',')
                    .append(b.getCatalogId()).append(',')
                    .append(b.getApplicationId() == null ? "" : b.getApplicationId().toString())
                    .append('\n');
            if (++n >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        String fmt = format == null ? "json" : format.toLowerCase(Locale.ROOT);
        out.put("format", fmt);
        out.put("count", items.size());
        if ("csv".equals(fmt)) out.put("csv", csv.toString());
        else out.put("items", items);
        out.put("cue", "Sonar QG ref binding export (Wave 94)");
        return out;
    }

    private Map<String, Object> seedStatus(SonarQgRefBindingEntity b) {
        // Lab: main branch OK; PRs ERROR
        String status = "BRANCH".equals(b.getRefType()) ? "OK" : "ERROR";
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("status", status);
        m.put("analysisCue", "seed-" + b.getRefType().toLowerCase(Locale.ROOT) + "-" + b.getRefName());
        try {
            m.put("conditionsJson", mapper.writeValueAsString(List.of(
                    Map.of("metric", "new_vulnerabilities", "status", status,
                            "actualValue", "OK".equals(status) ? "0" : "2"))));
        } catch (Exception e) {
            m.put("conditionsJson", "[]");
        }
        return m;
    }

    private Map<String, Object> fetchRefStatus(String base, String token, SonarQgRefBindingEntity b)
            throws Exception {
        StringBuilder url = new StringBuilder(trimSlash(base))
                .append("/api/qualitygates/project_status?projectKey=")
                .append(URLEncoder.encode(b.getSonarProjectKey(), StandardCharsets.UTF_8));
        if ("PULL_REQUEST".equals(b.getRefType())) {
            url.append("&pullRequest=").append(URLEncoder.encode(b.getRefName(), StandardCharsets.UTF_8));
        } else {
            url.append("&branch=").append(URLEncoder.encode(b.getRefName(), StandardCharsets.UTF_8));
        }
        JsonNode root = getJson(url.toString(), token).path("projectStatus");
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("status", root.path("status").asText("NONE"));
        m.put("conditionsJson", root.path("conditions").toString());
        m.put("analysisCue", root.path("period").path("parameter").asText(null));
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

    private SonarQgRefObservationEntity persistObservation(UUID tenantId, SonarQgRefBindingEntity b,
                                                           String status, String conditionsJson,
                                                           String analysisCue, String source, String actor) {
        SonarQgRefObservationEntity o = new SonarQgRefObservationEntity();
        o.setId(UUID.randomUUID());
        o.setTenantId(tenantId);
        o.setBindingId(b.getId());
        o.setCatalogId(b.getCatalogId());
        o.setApplicationId(b.getApplicationId());
        o.setSonarProjectKey(b.getSonarProjectKey());
        o.setRefType(b.getRefType());
        o.setRefName(b.getRefName());
        o.setStatus(status);
        o.setConditionsJson(conditionsJson);
        o.setAnalysisCue(analysisCue);
        o.setSource(source);
        o.setActor(actor);
        o.setCreatedAt(Instant.now());
        return observationRepository.save(o);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted,
                           int statusSynced, String actor) {
        SonarQgSyncRunEntity r = new SonarQgSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setStatusSynced(statusSynced);
        r.setBound(0);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private List<SonarQgRefBindingEntity> bindingsFor(UUID tenantId) {
        if (tenantId == null) return bindingRepository.findAllByOrderByRefTypeAscRefNameAsc();
        List<SonarQgRefBindingEntity> t = bindingRepository.findByTenantIdOrderByRefTypeAscRefNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return bindingRepository.findAllByOrderByRefTypeAscRefNameAsc();
    }

    private Map<String, Object> viewBinding(SonarQgRefBindingEntity b) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", b.getId().toString());
        m.put("catalogId", b.getCatalogId().toString());
        m.put("applicationId", b.getApplicationId() == null ? null : b.getApplicationId().toString());
        m.put("sonarProjectKey", b.getSonarProjectKey());
        m.put("refType", b.getRefType());
        m.put("refName", b.getRefName());
        m.put("enabled", b.isEnabled());
        m.put("lastStatus", b.getLastStatus());
        m.put("lastStatusAt", b.getLastStatusAt() == null ? null : b.getLastStatusAt().toString());
        return m;
    }

    private static String normalizeRefType(String raw, boolean required) {
        if (raw == null || raw.isBlank()) {
            if (required) throw new IllegalArgumentException("refType is required (BRANCH|PULL_REQUEST)");
            return null;
        }
        String t = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_');
        if ("PR".equals(t) || "PULLREQUEST".equals(t) || "PULL_REQUEST".equals(t)) return "PULL_REQUEST";
        if ("BRANCH".equals(t) || "BR".equals(t)) return "BRANCH";
        throw new IllegalArgumentException("refType must be BRANCH or PULL_REQUEST");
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
