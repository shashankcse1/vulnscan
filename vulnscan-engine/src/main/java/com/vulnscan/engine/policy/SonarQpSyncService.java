package com.vulnscan.engine.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.QualityProfileActivationEntity;
import com.vulnscan.core.entity.QualityProfileEntity;
import com.vulnscan.core.entity.SonarQpCatalogEntity;
import com.vulnscan.core.entity.SonarQpSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.QualityProfileActivationRepository;
import com.vulnscan.core.repository.QualityProfileRepository;
import com.vulnscan.core.repository.SonarQpCatalogRepository;
import com.vulnscan.core.repository.SonarQpSyncRunRepository;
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
 * Wave 88 — Sonar Quality Profile / rule DB catalog sync lite.
 * Catalog + activations + pull into local quality profiles — not full SonarQube SaaS.
 */
@Service
public class SonarQpSyncService {

    private final SonarQpCatalogRepository catalogRepository;
    private final SonarQpSyncRunRepository syncRunRepository;
    private final QualityProfileRepository profileRepository;
    private final QualityProfileActivationRepository activationRepository;
    private final ApplicationRepository applicationRepository;
    private final QualityProfileService qualityProfileService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public SonarQpSyncService(SonarQpCatalogRepository catalogRepository,
                              SonarQpSyncRunRepository syncRunRepository,
                              QualityProfileRepository profileRepository,
                              QualityProfileActivationRepository activationRepository,
                              ApplicationRepository applicationRepository,
                              QualityProfileService qualityProfileService,
                              AuditService auditService) {
        this.catalogRepository = catalogRepository;
        this.syncRunRepository = syncRunRepository;
        this.profileRepository = profileRepository;
        this.activationRepository = activationRepository;
        this.applicationRepository = applicationRepository;
        this.qualityProfileService = qualityProfileService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, String q, String language, Boolean pulled, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SonarQpCatalogEntity e : rowsFor(tenantId)) {
            if (language != null && !language.isBlank()
                    && !language.equalsIgnoreCase(e.getLanguage())) continue;
            if (pulled != null) {
                boolean isPulled = e.getLocalProfileId() != null;
                if (pulled != isPulled) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + e.getRemoteId() + " "
                        + e.getLanguage()).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(view(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Sonar QP catalog — sync/bind/pull-mapped (Wave 88)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<SonarQpCatalogEntity> rows = rowsFor(tenantId);
        int bound = 0;
        int pulled = 0;
        int rules = 0;
        Instant lastSync = null;
        for (SonarQpCatalogEntity e : rows) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLocalProfileId() != null) pulled++;
            rules += e.getRuleCount();
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("profiles", rows.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, rows.size() - bound));
        out.put("pulled", pulled);
        out.put("ruleActivations", rules);
        out.put("seedSource", catalogRepository.countBySource("SEED"));
        out.put("liveSource", catalogRepository.countBySource("LIVE"));
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(5));
        out.put("cue", "Sonar QP catalog summary (Wave 88)");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        boolean syncActivations = body == null || body.get("syncActivations") == null
                || Boolean.parseBoolean(String.valueOf(body.get("syncActivations")));
        String language = body == null ? null : str(body, "language");
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        String token = firstEnv("SONAR_TOKEN", "SONARQUBE_TOKEN");
        String base = firstEnv("SONAR_URL", "SONARQUBE_URL");
        if (base == null) base = "http://localhost:9000";

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && token != null) {
            mode = "profiles-live";
            try {
                candidates.addAll(fetchProfiles(base, token, language, limit, syncActivations));
            } catch (Exception ex) {
                mode = "profiles-seed(live-failed)";
                candidates.addAll(seedProfiles(language, limit));
            }
        } else {
            mode = forceSeed ? "profiles-forceSeed" : "profiles-seed(no-sonar)";
            candidates.addAll(seedProfiles(language, limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(view(upsert(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("SONAR_QP_SYNC", actor, "SonarQpCatalog", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Sonar QP sync dry-run — set dryRun:false; forceSeed for lab"
                : "Sonar quality profiles catalog synced");
        return out;
    }

    @Transactional
    public Map<String, Object> syncActivations(UUID catalogId, Map<String, Object> body,
                                               UUID tenantId, String actor) {
        SonarQpCatalogEntity e = catalogRepository.findById(catalogId)
                .orElseThrow(() -> new IllegalArgumentException("Sonar QP catalog entry not found"));
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        String token = firstEnv("SONAR_TOKEN", "SONARQUBE_TOKEN");
        String base = firstEnv("SONAR_URL", "SONARQUBE_URL");
        if (base == null) base = "http://localhost:9000";

        List<Map<String, Object>> acts;
        String mode;
        if (!forceSeed && token != null) {
            mode = "activations-live";
            try {
                acts = fetchActivations(base, token, e.getRemoteId(), 100);
            } catch (Exception ex) {
                mode = "activations-seed(live-failed)";
                acts = seedActivationsFor(e.getLanguage());
            }
        } else {
            mode = forceSeed ? "activations-forceSeed" : "activations-seed(no-sonar)";
            acts = seedActivationsFor(e.getLanguage());
        }

        if (!dryRun) {
            try {
                e.setActivationsJson(mapper.writeValueAsString(acts));
            } catch (Exception ignored) {
                e.setActivationsJson("[]");
            }
            e.setRuleCount(acts.size());
            e.setSyncedAt(Instant.now());
            e.setUpdatedAt(Instant.now());
            catalogRepository.save(e);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : 1, 0, 0, null, actor);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("catalogId", e.getId().toString());
        out.put("remoteId", e.getRemoteId());
        out.put("ruleCount", acts.size());
        out.put("activations", acts);
        out.put("cue", dryRun
                ? "Activations sync dry-run — set dryRun:false to persist"
                : "Sonar QP activations synced");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID catalogId, Map<String, Object> body, UUID tenantId, String actor) {
        SonarQpCatalogEntity e = catalogRepository.findById(catalogId)
                .orElseThrow(() -> new IllegalArgumentException("Sonar QP catalog entry not found"));
        boolean autoCreate = body == null || body.get("autoCreate") == null
                || Boolean.parseBoolean(String.valueOf(body.get("autoCreate")));
        UUID applicationId = null;
        if (body != null && body.get("applicationId") != null
                && !String.valueOf(body.get("applicationId")).isBlank()) {
            applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
            if (applicationRepository.findById(applicationId).isEmpty()) {
                throw new IllegalArgumentException("Application not found");
            }
        } else if (autoCreate) {
            ApplicationEntity app = findOrCreateApp(e.getName() + "-" + e.getLanguage(), tenantId);
            applicationId = app.getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        catalogRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("SONAR_QP_BOUND", actor, "SonarQpCatalog", e.getId().toString(),
                applicationId.toString(), tenantId);

        Map<String, Object> out = view(e);
        out.put("cue", "Sonar QP catalog entry bound to local application");
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        boolean bindApps = body == null || body.get("bindApps") == null
                || Boolean.parseBoolean(String.valueOf(body.get("bindApps")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 50));
        }

        if (rowsFor(tenantId).isEmpty() || forceSeed) {
            sync(Map.of("forceSeed", true, "dryRun", false, "limit", limit,
                    "syncActivations", true), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        int would = 0;

        for (SonarQpCatalogEntity cat : rowsFor(tenantId)) {
            if (results.size() >= limit) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("catalogId", cat.getId().toString());
            row.put("remoteId", cat.getRemoteId());
            row.put("name", cat.getName());
            row.put("language", cat.getLanguage());
            row.put("ruleCount", cat.getRuleCount());

            if (dryRun) {
                would++;
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }

            try {
                QualityProfileEntity local = upsertLocalProfile(tenantId, cat, actor);
                cat.setLocalProfileId(local.getId());
                cat.setLastPulledAt(Instant.now());
                cat.setUpdatedAt(Instant.now());
                catalogRepository.save(cat);
                pulled++;
                row.put("localProfileId", local.getId().toString());
                row.put("pulled", true);

                if (bindApps && cat.getApplicationId() != null) {
                    Map<String, Object> bindBody = new LinkedHashMap<>();
                    bindBody.put("profileIds", List.of(local.getId().toString()));
                    bindBody.put("mode", "REPLACE");
                    Map<String, Object> bindResult = qualityProfileService.bind(
                            cat.getApplicationId(), bindBody, tenantId, actor);
                    row.put("appBind", bindResult.get("cue"));
                    row.put("applicationId", cat.getApplicationId().toString());
                    bound++;
                }
            } catch (Exception ex) {
                row.put("error", ex.getMessage());
            }
            results.add(row);
        }

        recordRun(tenantId, "pull-mapped", dryRun, 0, dryRun ? 0 : pulled, dryRun ? 0 : bound, null, actor);
        auditService.record("SONAR_QP_PULL_MAPPED", actor, "SonarQpCatalog", null,
                "pulled=" + pulled + " bound=" + bound + " dryRun=" + dryRun, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("considered", results.size());
        out.put("pulled", dryRun ? 0 : pulled);
        out.put("bound", dryRun ? 0 : bound);
        out.put("wouldPull", dryRun ? would : 0);
        out.put("items", results);
        out.put("cue", dryRun
                ? "Pull-mapped dry-run — set dryRun:false to upsert local quality profiles"
                : "Pulled Sonar QPs into local quality profiles (Wave 88)");
        return out;
    }

    private QualityProfileEntity upsertLocalProfile(UUID tenantId, SonarQpCatalogEntity cat, String actor) {
        QualityProfileEntity e = (tenantId == null
                ? profileRepository.findByExternalId(cat.getRemoteId())
                : profileRepository.findByTenantIdAndExternalId(tenantId, cat.getRemoteId()))
                .orElseGet(QualityProfileEntity::new);
        boolean created = e.getId() == null;
        if (created) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setCreatedBy(actor == null ? "sonar-qp-sync" : actor);
            e.setBundled(false);
        }
        e.setTenantId(tenantId);
        e.setName(cat.getName());
        e.setLanguage(cat.getLanguage());
        e.setDescription("Pulled from Sonar QP " + cat.getRemoteId());
        e.setEnabled(true);
        e.setExternalId(cat.getRemoteId());
        e.setSource("SONAR");
        e.setUpdatedAt(Instant.now());
        profileRepository.save(e);

        // replace activations from catalog JSON
        activationRepository.deleteByProfileId(e.getId());
        Instant now = Instant.now();
        for (Map<String, Object> act : parseActivations(cat.getActivationsJson())) {
            QualityProfileActivationEntity a = new QualityProfileActivationEntity();
            a.setId(UUID.randomUUID());
            a.setProfileId(e.getId());
            a.setRuleKey(String.valueOf(act.get("ruleKey")));
            a.setActive(act.get("active") == null || Boolean.parseBoolean(String.valueOf(act.get("active"))));
            if (act.get("severity") != null) {
                a.setSeverity(String.valueOf(act.get("severity")).toUpperCase(Locale.ROOT));
            }
            a.setCreatedAt(now);
            a.setUpdatedAt(now);
            activationRepository.save(a);
        }
        return e;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "sonar-qp" : name.trim();
        for (ApplicationEntity a : applicationRepository.findAll()) {
            if (appName.equalsIgnoreCase(a.getName())
                    && (tenantId == null || a.getTenantId() == null || tenantId.equals(a.getTenantId()))) {
                return a;
            }
        }
        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName(appName);
        app.setVersion("latest");
        app.setTenantId(tenantId);
        app.setCriticality(3);
        app.setCreatedAt(Instant.now());
        app.setOwners("sonar-qp-sync");
        return applicationRepository.save(app);
    }

    private List<SonarQpCatalogEntity> rowsFor(UUID tenantId) {
        if (tenantId == null) return catalogRepository.findAllByOrderByLanguageAscNameAsc();
        List<SonarQpCatalogEntity> t = catalogRepository.findByTenantIdOrderByLanguageAscNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return catalogRepository.findAllByOrderByLanguageAscNameAsc();
    }

    private SonarQpCatalogEntity upsert(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        SonarQpCatalogEntity e = (tenantId == null
                ? catalogRepository.findByRemoteId(remoteId)
                : catalogRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(SonarQpCatalogEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setLanguage(String.valueOf(c.getOrDefault("language", "java")).toLowerCase(Locale.ROOT));
        e.setDefault(Boolean.parseBoolean(String.valueOf(c.getOrDefault("isDefault", false))));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> acts = c.get("activations") instanceof List<?> list
                ? (List<Map<String, Object>>) list : List.of();
        try {
            e.setActivationsJson(mapper.writeValueAsString(acts));
        } catch (Exception ex) {
            e.setActivationsJson("[]");
        }
        e.setRuleCount(acts.size());
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return catalogRepository.save(e);
    }

    private List<Map<String, Object>> seedProfiles(String language, int limit) {
        Object[][] rows = {
                {"AX-sonar-way-java", "Sonar Way", "java", true},
                {"AX-sonar-way-js", "Sonar Way", "javascript", true},
                {"AX-sonar-way-py", "Sonar Way", "python", true},
                {"AX-sonar-way-go", "Sonar Way", "go", true},
                {"AX-security-java", "Security hotspot pack", "java", false},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            String lang = String.valueOf(r[2]);
            if (language != null && !language.isBlank() && !language.equalsIgnoreCase(lang)) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("language", lang);
            m.put("isDefault", r[3]);
            m.put("activations", seedActivationsFor(lang));
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedActivationsFor(String language) {
        String lang = language == null ? "java" : language.toLowerCase(Locale.ROOT);
        List<String[]> rules = switch (lang) {
            case "javascript" -> List.of(
                    new String[]{"builtin:command-injection", "CRITICAL"},
                    new String[]{"builtin:eval-usage", "HIGH"},
                    new String[]{"builtin:hardcoded-password", "BLOCKER"},
                    new String[]{"sast.xss-sink", "HIGH"},
                    new String[]{"javascript:S2077", "CRITICAL"});
            case "python" -> List.of(
                    new String[]{"builtin:sql-injection-sink", "CRITICAL"},
                    new String[]{"builtin:command-injection", "CRITICAL"},
                    new String[]{"builtin:hardcoded-password", "BLOCKER"},
                    new String[]{"builtin:insecure-tls", "MAJOR"},
                    new String[]{"python:S2077", "CRITICAL"});
            case "go" -> List.of(
                    new String[]{"builtin:insecure-tls", "MAJOR"},
                    new String[]{"sast.sql-injection", "CRITICAL"},
                    new String[]{"go:S2068", "BLOCKER"});
            default -> List.of(
                    new String[]{"builtin:sql-injection-sink", "CRITICAL"},
                    new String[]{"builtin:command-injection", "CRITICAL"},
                    new String[]{"builtin:hardcoded-password", "BLOCKER"},
                    new String[]{"sast.sql-injection", "CRITICAL"},
                    new String[]{"sast.xss-sink", "HIGH"},
                    new String[]{"java:S3649", "CRITICAL"});
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (String[] r : rules) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("ruleKey", r[0]);
            m.put("active", true);
            m.put("severity", r[1]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> fetchProfiles(String base, String token, String language,
                                                    int limit, boolean syncActivations) throws Exception {
        String root = base.replaceAll("/+$", "");
        String url = root + "/api/qualityprofiles/search";
        if (language != null && !language.isBlank()) {
            url += "?language=" + URLEncoder.encode(language, StandardCharsets.UTF_8);
        }
        HttpRequest req = authedGet(url, token);
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("Sonar " + resp.statusCode());
        }
        JsonNode profiles = mapper.readTree(resp.body()).path("profiles");
        List<Map<String, Object>> out = new ArrayList<>();
        if (!profiles.isArray()) return out;
        for (JsonNode n : profiles) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            String key = n.path("key").asText(n.path("name").asText(""));
            if (key.isBlank()) continue;
            m.put("remoteId", key);
            m.put("name", n.path("name").asText(key));
            m.put("language", n.path("language").asText("java").toLowerCase(Locale.ROOT));
            m.put("isDefault", n.path("isDefault").asBoolean(false));
            List<Map<String, Object>> acts = List.of();
            if (syncActivations) {
                try {
                    acts = fetchActivations(root, token, key, 50);
                } catch (Exception ignored) {
                    acts = seedActivationsFor(String.valueOf(m.get("language")));
                }
            } else {
                acts = seedActivationsFor(String.valueOf(m.get("language")));
            }
            m.put("activations", acts);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> fetchActivations(String base, String token, String qprofile, int limit)
            throws Exception {
        String root = base.replaceAll("/+$", "");
        String url = root + "/api/rules/search?activation=true&qprofile="
                + URLEncoder.encode(qprofile, StandardCharsets.UTF_8)
                + "&ps=" + Math.min(limit, 100);
        HttpRequest req = authedGet(url, token);
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("Sonar rules " + resp.statusCode());
        }
        JsonNode rules = mapper.readTree(resp.body()).path("rules");
        List<Map<String, Object>> out = new ArrayList<>();
        if (!rules.isArray()) return out;
        for (JsonNode n : rules) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("ruleKey", n.path("key").asText());
            m.put("active", true);
            m.put("severity", n.path("severity").asText(null));
            out.add(m);
        }
        return out;
    }

    private HttpRequest authedGet(String url, String token) {
        // Sonar token as Basic user:token or Bearer
        String auth = Base64.getEncoder().encodeToString((token + ":").getBytes(StandardCharsets.UTF_8));
        return HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Basic " + auth)
                .header("Accept", "application/json")
                .GET()
                .build();
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted,
                           int pulled, int bound, String error, String actor) {
        SonarQpSyncRunEntity r = new SonarQpSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setPulled(pulled);
        r.setBound(bound);
        r.setError(error);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private List<Map<String, Object>> recentRuns(int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (SonarQpSyncRunEntity r : syncRunRepository.findAllByOrderByCreatedAtDesc()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("pulled", r.getPulled());
            m.put("bound", r.getBound());
            m.put("at", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private Map<String, Object> view(SonarQpCatalogEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("language", e.getLanguage());
        m.put("isDefault", e.isDefault());
        m.put("ruleCount", e.getRuleCount());
        m.put("activations", parseActivations(e.getActivationsJson()));
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("localProfileId", e.getLocalProfileId() == null ? null : e.getLocalProfileId().toString());
        m.put("pulled", e.getLocalProfileId() != null);
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> parseActivations(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return mapper.readValue(json, List.class);
        } catch (Exception e) {
            return List.of();
        }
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
}
