package com.vulnscan.engine.ci;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SecretScanningAlertEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.SecretScanningAlertRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.fix.ContinuousAutoPrService;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 69 — GitHub Secret Scanning alerts inbox (GHAS lite).
 * Mirrors GET/PATCH /repos/{owner}/{repo}/secret-scanning/alerts.
 * Never persists secret plaintext — type + location only.
 */
@Service
public class SecretScanningAlertService {

    private static final Set<String> STATES = Set.of("OPEN", "RESOLVED");
    /** GitHub Secret Scanning resolution values. */
    private static final Set<String> RESOLUTIONS = Set.of(
            "false_positive", "wont_fix", "revoked", "used_in_tests");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final SecretScanningAlertRepository alertRepository;
    private final FindingRepository findingRepository;
    private final ContinuousAutoPrService continuousAutoPrService;
    private final AuditService auditService;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public SecretScanningAlertService(SecretScanningAlertRepository alertRepository,
                                      FindingRepository findingRepository,
                                      @Lazy ContinuousAutoPrService continuousAutoPrService,
                                      AuditService auditService) {
        this.alertRepository = alertRepository;
        this.findingRepository = findingRepository;
        this.continuousAutoPrService = continuousAutoPrService;
        this.auditService = auditService;
    }

    public Map<String, Object> list(String state, String secretType, String validity,
                                    String ownerRepo, int limit) {
        int lim = Math.max(1, Math.min(limit <= 0 ? 50 : limit, 200));
        List<SecretScanningAlertEntity> all = alertRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc();
        List<Map<String, Object>> items = new ArrayList<>();
        Map<String, Long> byState = new LinkedHashMap<>();
        Map<String, Long> bySecretType = new LinkedHashMap<>();
        Map<String, Long> byValidity = new LinkedHashMap<>();
        for (SecretScanningAlertEntity e : all) {
            byState.merge(e.getState() == null ? "UNKNOWN" : e.getState(), 1L, Long::sum);
            bySecretType.merge(e.getSecretType() == null ? "UNKNOWN" : e.getSecretType(), 1L, Long::sum);
            byValidity.merge(e.getValidity() == null ? "unknown" : e.getValidity(), 1L, Long::sum);
            if (state != null && !state.isBlank() && !state.equalsIgnoreCase(e.getState())) continue;
            if (secretType != null && !secretType.isBlank()
                    && (e.getSecretType() == null || !secretType.equalsIgnoreCase(e.getSecretType()))) continue;
            if (validity != null && !validity.isBlank()
                    && (e.getValidity() == null || !validity.equalsIgnoreCase(e.getValidity()))) continue;
            if (ownerRepo != null && !ownerRepo.isBlank()
                    && !ownerRepo.equalsIgnoreCase(e.getOwnerRepo())) continue;
            if (items.size() < lim) items.add(toView(e));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("total", all.size());
        out.put("byState", byState);
        out.put("bySecretType", bySecretType);
        out.put("byValidity", byValidity);
        out.put("items", items);
        out.put("resolutions", RESOLUTIONS);
        out.put("cue", "GitHub Secret Scanning alerts inbox — GHAS lite (Wave 69); no secret plaintext stored");
        return out;
    }

    public Map<String, Object> get(UUID id) {
        SecretScanningAlertEntity e = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Secret scanning alert not found"));
        Map<String, Object> out = toView(e);
        out.put("cue", "Secret Scanning alert detail");
        return out;
    }

    public Map<String, Object> summary() {
        Map<String, Object> listed = list(null, null, null, null, 20);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", listed.get("total"));
        out.put("byState", listed.get("byState"));
        out.put("bySecretType", listed.get("bySecretType"));
        out.put("byValidity", listed.get("byValidity"));
        out.put("open", alertRepository.countByState("OPEN"));
        out.put("recent", listed.get("items"));
        out.put("cue", "Secret Scanning alerts inbox summary");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && body.get("forceSeed") != null
                && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }
        String token = firstEnv("GITHUB_TOKEN", "GH_TOKEN");
        List<String> repos = resolveRepos(body, tenantId);

        List<Map<String, Object>> upserted = new ArrayList<>();
        List<Map<String, Object>> preview = new ArrayList<>();
        String mode;

        if (forceSeed || token == null || token.isBlank()) {
            mode = forceSeed ? "forceSeed" : "seed(no-token)";
            for (Map<String, Object> seed : seedAlerts(repos.isEmpty() ? List.of("acme/demo") : repos, limit)) {
                preview.add(seed);
                if (!dryRun) upserted.add(toView(upsertFromNormalized(seed, tenantId, null)));
            }
        } else {
            mode = "github";
            int remaining = limit;
            for (String repo : repos) {
                if (remaining <= 0) break;
                try {
                    List<Map<String, Object>> gh = fetchGithubAlerts(repo, token, Math.min(remaining, 30));
                    for (Map<String, Object> alert : gh) {
                        if (remaining <= 0) break;
                        Map<String, Object> normalized = normalizeGithub(repo, alert);
                        preview.add(normalized);
                        if (!dryRun) upserted.add(toView(upsertFromNormalized(normalized, tenantId, alert)));
                        remaining--;
                    }
                } catch (Exception ex) {
                    preview.add(Map.of("ownerRepo", repo, "error", String.valueOf(ex.getMessage())));
                }
            }
            if (preview.isEmpty()) {
                mode = "seed(empty-github)";
                for (Map<String, Object> seed : seedAlerts(repos.isEmpty() ? List.of("acme/demo") : repos, Math.min(limit, 3))) {
                    preview.add(seed);
                    if (!dryRun) upserted.add(toView(upsertFromNormalized(seed, tenantId, null)));
                }
            }
        }

        if (!dryRun && !upserted.isEmpty()) {
            auditService.record("SECRET_SCANNING_ALERTS_SYNCED", actor, "SecretScanningAlert",
                    null, "upserted=" + upserted.size() + " mode=" + mode, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("repos", repos);
        out.put("checked", preview.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? preview : upserted);
        out.put("cue", dryRun
                ? "Sync dry-run — set dryRun:false to persist; forceSeed=true for lab without GitHub"
                : "Secret Scanning alerts synced into inbox");
        return out;
    }

    @Transactional
    public Map<String, Object> resolve(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        SecretScanningAlertEntity e = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Secret scanning alert not found"));
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String resolution = body == null ? null : str(body, "resolution");
        if (resolution == null) resolution = body == null ? null : str(body, "resolvedReason");
        resolution = normalizeResolution(resolution);
        if (resolution == null || !RESOLUTIONS.contains(resolution)) {
            throw new IllegalArgumentException(
                    "resolution required: false_positive | wont_fix | revoked | used_in_tests");
        }
        String comment = body == null ? null : str(body, "resolvedComment");
        if (comment == null) comment = body == null ? null : str(body, "comment");
        if (comment != null && comment.length() > 280) comment = comment.substring(0, 280);

        boolean pushGithub = body != null && body.get("pushGithub") != null
                && Boolean.parseBoolean(String.valueOf(body.get("pushGithub")));
        String githubDetail = null;
        if (pushGithub && e.getGithubAlertNumber() != null) {
            String token = firstEnv("GITHUB_TOKEN", "GH_TOKEN");
            if (token != null && !token.isBlank()) {
                try {
                    Map<String, Object> patch = new LinkedHashMap<>();
                    patch.put("state", "resolved");
                    patch.put("resolution", resolution);
                    if (comment != null) patch.put("resolution_comment", comment);
                    githubDetail = patchGithubAlert(e.getOwnerRepo(), e.getGithubAlertNumber(), token, patch);
                } catch (Exception ex) {
                    githubDetail = "GitHub push failed: " + ex.getMessage();
                }
            } else {
                githubDetail = "GITHUB_TOKEN missing — local resolve only";
            }
        }

        if (!dryRun) {
            e.setState("RESOLVED");
            e.setResolution(resolution);
            e.setResolvedComment(comment);
            e.setResolvedAt(Instant.now());
            e.setResolvedBy(actor);
            e.setUpdatedAt(Instant.now());
            alertRepository.save(e);
            auditService.record("SECRET_SCANNING_ALERT_RESOLVED", actor, "SecretScanningAlert",
                    id.toString(), resolution, tenantId);
        }

        Map<String, Object> out = toView(e);
        out.put("dryRun", dryRun);
        out.put("wouldResolve", dryRun);
        out.put("githubDetail", githubDetail);
        out.put("cue", dryRun
                ? "Resolve dry-run — omit dryRun or set false to persist"
                : "Alert resolved");
        return out;
    }

    @Transactional
    public Map<String, Object> reopen(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        SecretScanningAlertEntity e = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Secret scanning alert not found"));
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        boolean pushGithub = body != null && body.get("pushGithub") != null
                && Boolean.parseBoolean(String.valueOf(body.get("pushGithub")));
        String githubDetail = null;
        if (pushGithub && e.getGithubAlertNumber() != null) {
            String token = firstEnv("GITHUB_TOKEN", "GH_TOKEN");
            if (token != null && !token.isBlank()) {
                try {
                    githubDetail = patchGithubAlert(e.getOwnerRepo(), e.getGithubAlertNumber(), token,
                            Map.of("state", "open"));
                } catch (Exception ex) {
                    githubDetail = "GitHub push failed: " + ex.getMessage();
                }
            } else {
                githubDetail = "GITHUB_TOKEN missing — local reopen only";
            }
        }

        if (!dryRun) {
            e.setState("OPEN");
            e.setResolution(null);
            e.setResolvedComment(null);
            e.setResolvedAt(null);
            e.setResolvedBy(null);
            e.setUpdatedAt(Instant.now());
            alertRepository.save(e);
            auditService.record("SECRET_SCANNING_ALERT_REOPENED", actor, "SecretScanningAlert",
                    id.toString(), null, tenantId);
        }

        Map<String, Object> out = toView(e);
        out.put("dryRun", dryRun);
        out.put("wouldReopen", dryRun);
        out.put("githubDetail", githubDetail);
        out.put("cue", dryRun
                ? "Reopen dry-run — omit dryRun or set false to persist"
                : "Alert reopened");
        return out;
    }

    @Transactional
    public Map<String, Object> linkFindings(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        SecretScanningAlertEntity e = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Secret scanning alert not found"));
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 50));
        }

        List<String> matched = new ArrayList<>();
        if (body != null && body.get("findingIds") instanceof List<?> list) {
            for (Object o : list) {
                if (o == null) continue;
                try {
                    UUID fid = UUID.fromString(String.valueOf(o));
                    if (findingRepository.findById(fid).isPresent()) matched.add(fid.toString());
                } catch (Exception ignored) {
                }
            }
        }
        if (matched.isEmpty()) {
            String secretType = e.getSecretType() == null ? "" : e.getSecretType().toLowerCase(Locale.ROOT);
            String path = e.getLocationPath() == null ? "" : e.getLocationPath().toLowerCase(Locale.ROOT);
            String display = e.getSecretTypeDisplayName() == null ? ""
                    : e.getSecretTypeDisplayName().toLowerCase(Locale.ROOT);
            for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
                if (matched.size() >= limit) break;
                boolean secretsCat = f.getCategory() == FindingCategory.SECRET;
                String title = f.getTitle() == null ? "" : f.getTitle().toLowerCase(Locale.ROOT);
                String loc = f.getLocation() == null ? "" : f.getLocation().toLowerCase(Locale.ROOT);
                String sub = f.getSubCategory() == null ? "" : f.getSubCategory().toLowerCase(Locale.ROOT);
                String engine = f.getRawTool() == null ? "" : f.getRawTool().toLowerCase(Locale.ROOT);
                boolean hit = false;
                if (!path.isBlank() && loc.contains(path)) hit = true;
                if (!secretType.isBlank() && (title.contains(secretType) || sub.contains(secretType)
                        || secretType.contains(sub) && !sub.isBlank())) hit = true;
                if (!display.isBlank() && title.contains(display)) hit = true;
                if (secretsCat && (engine.contains("gitleaks") || engine.contains("secret")
                        || title.contains("password") || title.contains("token") || title.contains("key"))) {
                    if (!path.isBlank() || !secretType.isBlank()) {
                        // already evaluated; if no path/type match keep secrets-only soft match
                    } else {
                        hit = true;
                    }
                }
                if (hit) matched.add(f.getId().toString());
            }
        }

        if (!dryRun) {
            Set<String> merged = new LinkedHashSet<>(parseIds(e.getFindingIdsJson()));
            merged.addAll(matched);
            e.setFindingIdsJson(toJson(new ArrayList<>(merged)));
            if (body != null && body.get("scanId") != null) {
                try {
                    e.setScanJobId(UUID.fromString(String.valueOf(body.get("scanId"))));
                } catch (Exception ignored) {
                }
            }
            e.setUpdatedAt(Instant.now());
            alertRepository.save(e);
            auditService.record("SECRET_SCANNING_ALERT_LINKED", actor, "SecretScanningAlert",
                    id.toString(), "linked=" + matched.size(), tenantId);
        }

        Map<String, Object> out = toView(e);
        out.put("dryRun", dryRun);
        out.put("matched", matched.size());
        out.put("findingIds", matched);
        out.put("cue", dryRun
                ? "Link-findings dry-run — set dryRun:false to persist"
                : "Alert linked to VulnScan SECRETS findings (type/path match)");
        return out;
    }

    private List<String> resolveRepos(Map<String, Object> body, UUID tenantId) {
        List<String> repos = new ArrayList<>();
        if (body != null && body.get("ownerRepo") != null
                && !String.valueOf(body.get("ownerRepo")).isBlank()) {
            repos.add(String.valueOf(body.get("ownerRepo")).trim());
            return repos;
        }
        if (body != null && body.get("repos") instanceof List<?> list) {
            for (Object o : list) {
                if (o != null && String.valueOf(o).contains("/")) repos.add(String.valueOf(o).trim());
            }
            if (!repos.isEmpty()) return repos;
        }
        try {
            Map<String, Object> listed = continuousAutoPrService.listRepos(tenantId);
            Object raw = listed.get("repos");
            if (raw instanceof List<?> list) {
                for (Object o : list) {
                    if (o instanceof Map<?, ?> m && m.get("ownerRepo") != null) {
                        repos.add(String.valueOf(m.get("ownerRepo")));
                    } else if (o != null && String.valueOf(o).contains("/")) {
                        repos.add(String.valueOf(o));
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return repos;
    }

    private List<Map<String, Object>> seedAlerts(List<String> repos, int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        String[][] samples = {
                {"github_personal_access_token", "GitHub Personal Access Token", "active",
                        ".env", "3"},
                {"aws_access_key_id", "Amazon AWS Access Key ID", "active",
                        "deploy/config.yml", "12"},
                {"slack_incoming_webhook_url", "Slack Incoming Webhook URL", "unknown",
                        "docs/setup.md", "40"},
                {"npm_token", "npm access token", "inactive",
                        ".npmrc", "1"},
        };
        int n = 0;
        for (String repo : repos) {
            for (String[] s : samples) {
                if (n >= limit) return out;
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("ownerRepo", repo);
                row.put("githubAlertNumber", 3000 + n + 1);
                row.put("githubAlertUrl", "https://github.com/" + repo + "/security/secret-scanning/" + (3000 + n + 1));
                row.put("secretType", s[0]);
                row.put("secretTypeDisplayName", s[1]);
                row.put("validity", s[2]);
                row.put("state", "OPEN");
                row.put("locationPath", s[3]);
                row.put("locationStartLine", Integer.parseInt(s[4]));
                row.put("commitSha", "sec" + (2000 + n));
                out.add(row);
                n++;
            }
        }
        return out;
    }

    private SecretScanningAlertEntity upsertFromNormalized(Map<String, Object> n, UUID tenantId,
                                                           Map<String, Object> raw) {
        String ownerRepo = String.valueOf(n.get("ownerRepo"));
        Integer num = n.get("githubAlertNumber") instanceof Number x
                ? x.intValue()
                : Integer.parseInt(String.valueOf(n.get("githubAlertNumber")));
        SecretScanningAlertEntity e = alertRepository.findByOwnerRepoAndGithubAlertNumber(ownerRepo, num)
                .orElseGet(SecretScanningAlertEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setTenantId(tenantId);
        }
        e.setOwnerRepo(ownerRepo);
        e.setGithubAlertNumber(num);
        e.setGithubAlertUrl(str(n, "githubAlertUrl"));
        e.setSecretType(str(n, "secretType"));
        e.setSecretTypeDisplayName(str(n, "secretTypeDisplayName"));
        e.setValidity(normalizeValidity(str(n, "validity")));
        e.setState(normalizeState(str(n, "state")));
        e.setLocationPath(str(n, "locationPath"));
        if (n.get("locationStartLine") instanceof Number ln) {
            e.setLocationStartLine(ln.intValue());
        }
        e.setCommitSha(str(n, "commitSha"));
        if (str(n, "resolution") != null) e.setResolution(normalizeResolution(str(n, "resolution")));
        e.setLastSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        if (raw != null) {
            try {
                // Strip any accidental secret fields before persist
                Map<String, Object> safe = new LinkedHashMap<>(raw);
                safe.remove("secret");
                safe.remove("secret_value");
                String json = MAPPER.writeValueAsString(safe);
                e.setRawJson(json.length() > 8192 ? json.substring(0, 8192) : json);
            } catch (Exception ignored) {
            }
        }
        return alertRepository.save(e);
    }

    private Map<String, Object> normalizeGithub(String ownerRepo, Map<String, Object> alert) {
        Map<String, Object> n = new LinkedHashMap<>();
        n.put("ownerRepo", ownerRepo);
        n.put("githubAlertNumber", alert.get("number"));
        n.put("githubAlertUrl", alert.get("html_url") != null ? alert.get("html_url") : alert.get("url"));
        n.put("state", normalizeState(String.valueOf(alert.getOrDefault("state", "open"))));
        n.put("resolution", alert.get("resolution"));
        n.put("secretType", alert.get("secret_type"));
        n.put("secretTypeDisplayName", alert.get("secret_type_display_name"));
        n.put("validity", alert.get("validity"));
        Object loc = alert.get("first_location");
        if (loc == null) loc = alert.get("locations");
        if (loc instanceof List<?> list && !list.isEmpty() && list.get(0) instanceof Map<?, ?> m) {
            n.put("locationPath", m.get("path") != null ? m.get("path") : m.get("details") instanceof Map<?, ?> d
                    ? d.get("path") : null);
            Object details = m.get("details");
            if (details instanceof Map<?, ?> d) {
                if (n.get("locationPath") == null) n.put("locationPath", d.get("path"));
                Object line = d.get("start_line");
                if (line instanceof Number ln) n.put("locationStartLine", ln.intValue());
            }
        } else if (loc instanceof Map<?, ?> m) {
            n.put("locationPath", m.get("path"));
            Object line = m.get("start_line");
            if (line instanceof Number ln) n.put("locationStartLine", ln.intValue());
        }
        return n;
    }

    private List<Map<String, Object>> fetchGithubAlerts(String ownerRepo, String token, int perPage)
            throws Exception {
        String url = "https://api.github.com/repos/" + ownerRepo
                + "/secret-scanning/alerts?state=open&per_page=" + perPage;
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(20))
                .header("Accept", "application/vnd.github+json")
                .header("Authorization", "Bearer " + token)
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("User-Agent", "vulnscan")
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) {
            throw new IllegalStateException("GitHub " + resp.statusCode() + " for " + ownerRepo);
        }
        return MAPPER.readValue(resp.body(), new TypeReference<List<Map<String, Object>>>() {});
    }

    private String patchGithubAlert(String ownerRepo, int number, String token, Map<String, Object> body)
            throws Exception {
        String url = "https://api.github.com/repos/" + ownerRepo + "/secret-scanning/alerts/" + number;
        String json = MAPPER.writeValueAsString(body);
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(20))
                .header("Accept", "application/vnd.github+json")
                .header("Authorization", "Bearer " + token)
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("User-Agent", "vulnscan")
                .method("PATCH", HttpRequest.BodyPublishers.ofString(json))
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) {
            throw new IllegalStateException("GitHub " + resp.statusCode());
        }
        return "ok";
    }

    private Map<String, Object> toView(SecretScanningAlertEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("ownerRepo", e.getOwnerRepo());
        m.put("githubAlertNumber", e.getGithubAlertNumber());
        m.put("githubAlertUrl", e.getGithubAlertUrl());
        m.put("secretType", e.getSecretType());
        m.put("secretTypeDisplayName", e.getSecretTypeDisplayName());
        m.put("state", e.getState());
        m.put("resolution", e.getResolution());
        m.put("resolvedAt", e.getResolvedAt() == null ? null : e.getResolvedAt().toString());
        m.put("resolvedBy", e.getResolvedBy());
        m.put("resolvedComment", e.getResolvedComment());
        m.put("validity", e.getValidity());
        m.put("locationPath", e.getLocationPath());
        m.put("locationStartLine", e.getLocationStartLine());
        m.put("commitSha", e.getCommitSha());
        m.put("findingIds", parseIds(e.getFindingIdsJson()));
        m.put("scanJobId", e.getScanJobId() == null ? null : e.getScanJobId().toString());
        m.put("lastSyncedAt", e.getLastSyncedAt() == null ? null : e.getLastSyncedAt().toString());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        return m;
    }

    private static String normalizeState(String raw) {
        if (raw == null || raw.isBlank()) return "OPEN";
        String s = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_');
        if ("RESOLVED".equals(s) || "CLOSED".equals(s) || "DISMISSED".equals(s)) return "RESOLVED";
        if (STATES.contains(s)) return s;
        return "OPEN";
    }

    private static String normalizeResolution(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String s = raw.trim().toLowerCase(Locale.ROOT).replace(' ', '_').replace('-', '_');
        if ("won't_fix".equals(s) || "wontfix".equals(s)) return "wont_fix";
        if ("falsepositive".equals(s) || "false-positive".equals(s)) return "false_positive";
        if ("usedintests".equals(s) || "used-in-tests".equals(s)) return "used_in_tests";
        return s;
    }

    private static String normalizeValidity(String raw) {
        if (raw == null || raw.isBlank()) return "unknown";
        String s = raw.trim().toLowerCase(Locale.ROOT);
        if (s.equals("active") || s.equals("inactive") || s.equals("unknown")) return s;
        return "unknown";
    }

    private static String str(Map<String, Object> m, String key) {
        if (m == null || m.get(key) == null) return null;
        String s = String.valueOf(m.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static String firstEnv(String... keys) {
        for (String k : keys) {
            String v = System.getenv(k);
            if (v != null && !v.isBlank()) return v;
        }
        return null;
    }

    private List<String> parseIds(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return MAPPER.readValue(json, new TypeReference<List<String>>() {});
        } catch (Exception e) {
            return List.of();
        }
    }

    private String toJson(List<String> ids) {
        try {
            return MAPPER.writeValueAsString(ids);
        } catch (Exception e) {
            return "[]";
        }
    }
}
