package com.vulnscan.engine.fix;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SecurityAlertEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.SecurityAlertRepository;
import com.vulnscan.engine.audit.AuditService;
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
 * Wave 63 — Dependabot security-alerts inbox (GitHub Dependabot Alerts API lite).
 * Mirrors list / dismiss / reopen from docs.github.com/rest/dependabot/alerts.
 */
@Service
public class SecurityAlertService {

    private static final Set<String> STATES = Set.of("OPEN", "DISMISSED", "FIXED", "AUTO_DISMISSED");
    private static final Set<String> DISMISS_REASONS = Set.of(
            "fix_started", "inaccurate", "no_bandwidth", "not_used", "tolerable_risk");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final SecurityAlertRepository alertRepository;
    private final FindingRepository findingRepository;
    private final ContinuousAutoPrService continuousAutoPrService;
    private final MultiOrgAutoPrService multiOrgAutoPrService;
    private final AuditService auditService;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public SecurityAlertService(SecurityAlertRepository alertRepository,
                                FindingRepository findingRepository,
                                @Lazy ContinuousAutoPrService continuousAutoPrService,
                                @Lazy MultiOrgAutoPrService multiOrgAutoPrService,
                                AuditService auditService) {
        this.alertRepository = alertRepository;
        this.findingRepository = findingRepository;
        this.continuousAutoPrService = continuousAutoPrService;
        this.multiOrgAutoPrService = multiOrgAutoPrService;
        this.auditService = auditService;
    }

    public Map<String, Object> list(String state, String severity, String ownerRepo,
                                    String ecosystem, int limit) {
        return list(state, severity, ownerRepo, ecosystem, null, limit);
    }

    public Map<String, Object> list(String state, String severity, String ownerRepo,
                                    String ecosystem, String org, int limit) {
        int lim = Math.max(1, Math.min(limit <= 0 ? 50 : limit, 200));
        List<SecurityAlertEntity> all = alertRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc();
        List<Map<String, Object>> items = new ArrayList<>();
        Map<String, Long> byState = new LinkedHashMap<>();
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        Map<String, Long> byOrg = new LinkedHashMap<>();
        for (SecurityAlertEntity e : all) {
            ensureOrgLogin(e);
            byState.merge(e.getState() == null ? "UNKNOWN" : e.getState(), 1L, Long::sum);
            bySeverity.merge(e.getSeverity() == null ? "UNKNOWN" : e.getSeverity(), 1L, Long::sum);
            String orgLogin = e.getOrgLogin() == null ? "(unknown)" : e.getOrgLogin();
            byOrg.merge(orgLogin, 1L, Long::sum);
            if (state != null && !state.isBlank()
                    && !state.equalsIgnoreCase(e.getState())) continue;
            if (severity != null && !severity.isBlank()
                    && !severity.equalsIgnoreCase(e.getSeverity())) continue;
            if (ownerRepo != null && !ownerRepo.isBlank()
                    && !ownerRepo.equalsIgnoreCase(e.getOwnerRepo())) continue;
            if (org != null && !org.isBlank()
                    && !org.equalsIgnoreCase(e.getOrgLogin())) continue;
            if (ecosystem != null && !ecosystem.isBlank()
                    && (e.getEcosystem() == null || !ecosystem.equalsIgnoreCase(e.getEcosystem()))) continue;
            if (items.size() < lim) items.add(toView(e));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("total", all.size());
        out.put("byState", byState);
        out.put("bySeverity", bySeverity);
        out.put("byOrg", byOrg);
        out.put("items", items);
        out.put("dismissReasons", DISMISS_REASONS);
        out.put("cue", "Dependabot security-alerts inbox — GitHub Alerts API lite");
        return out;
    }

    public Map<String, Object> get(UUID id) {
        SecurityAlertEntity e = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Security alert not found"));
        Map<String, Object> out = toView(e);
        out.put("cue", "Dependabot alert detail");
        return out;
    }

    public Map<String, Object> summary() {
        Map<String, Object> listed = list(null, null, null, null, null, 20);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", listed.get("total"));
        out.put("byState", listed.get("byState"));
        out.put("bySeverity", listed.get("bySeverity"));
        out.put("byOrg", listed.get("byOrg"));
        out.put("open", alertRepository.countByState("OPEN"));
        out.put("recent", listed.get("items"));
        out.put("cue", "Security-alerts inbox summary (incl. byOrg — Wave 78)");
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
            for (Map<String, Object> seed : seedAlerts(repos.isEmpty()
                    ? List.of("acme/demo") : repos, limit)) {
                preview.add(seed);
                if (!dryRun) {
                    SecurityAlertEntity saved = upsertFromSeed(seed, tenantId);
                    upserted.add(toView(saved));
                }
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
                        if (!dryRun) {
                            SecurityAlertEntity saved = upsertFromNormalized(normalized, tenantId, alert);
                            upserted.add(toView(saved));
                        }
                        remaining--;
                    }
                } catch (Exception ex) {
                    Map<String, Object> err = new LinkedHashMap<>();
                    err.put("ownerRepo", repo);
                    err.put("error", ex.getMessage());
                    preview.add(err);
                }
            }
            if (preview.isEmpty()) {
                mode = "seed(empty-github)";
                for (Map<String, Object> seed : seedAlerts(repos.isEmpty()
                        ? List.of("acme/demo") : repos, Math.min(limit, 3))) {
                    preview.add(seed);
                    if (!dryRun) {
                        upserted.add(toView(upsertFromSeed(seed, tenantId)));
                    }
                }
            }
        }

        if (!dryRun && !upserted.isEmpty()) {
            auditService.record("SECURITY_ALERTS_SYNCED", actor, "SecurityAlert",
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
                : "Security alerts synced into inbox");
        return out;
    }

    @Transactional
    public Map<String, Object> dismiss(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        SecurityAlertEntity e = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Security alert not found"));
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String reason = body == null || body.get("dismissedReason") == null
                ? null : String.valueOf(body.get("dismissedReason")).trim().toLowerCase(Locale.ROOT);
        if (reason == null || reason.isBlank()) {
            reason = body == null || body.get("reason") == null
                    ? null : String.valueOf(body.get("reason")).trim().toLowerCase(Locale.ROOT);
        }
        if (reason == null || !DISMISS_REASONS.contains(reason)) {
            throw new IllegalArgumentException(
                    "dismissedReason required: " + String.join(", ", DISMISS_REASONS));
        }
        String comment = body == null || body.get("dismissedComment") == null
                ? null : String.valueOf(body.get("dismissedComment"));
        if (comment != null && comment.length() > 280) comment = comment.substring(0, 280);

        boolean pushGithub = body != null && body.get("pushGithub") != null
                && Boolean.parseBoolean(String.valueOf(body.get("pushGithub")));
        String githubDetail = null;
        if (pushGithub && e.getGithubAlertNumber() != null) {
            String token = firstEnv("GITHUB_TOKEN", "GH_TOKEN");
            if (token != null && !token.isBlank()) {
                try {
                    githubDetail = patchGithubAlert(e.getOwnerRepo(), e.getGithubAlertNumber(), token,
                            Map.of("state", "dismissed",
                                    "dismissed_reason", reason,
                                    "dismissed_comment", comment == null ? "" : comment));
                } catch (Exception ex) {
                    githubDetail = "GitHub push failed: " + ex.getMessage();
                }
            } else {
                githubDetail = "GITHUB_TOKEN missing — local dismiss only";
            }
        }

        if (!dryRun) {
            e.setState("DISMISSED");
            e.setDismissedReason(reason);
            e.setDismissedComment(comment);
            e.setDismissedAt(Instant.now());
            e.setDismissedBy(actor);
            e.setUpdatedAt(Instant.now());
            alertRepository.save(e);
            auditService.record("SECURITY_ALERT_DISMISSED", actor, "SecurityAlert",
                    id.toString(), reason, tenantId);
        }

        Map<String, Object> out = toView(e);
        out.put("dryRun", dryRun);
        out.put("wouldDismiss", dryRun);
        out.put("githubDetail", githubDetail);
        out.put("cue", dryRun
                ? "Dismiss dry-run — omit dryRun or set false to persist"
                : "Alert dismissed (Dependabot reason: " + reason + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> reopen(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        SecurityAlertEntity e = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Security alert not found"));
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
            e.setDismissedReason(null);
            e.setDismissedComment(null);
            e.setDismissedAt(null);
            e.setDismissedBy(null);
            e.setUpdatedAt(Instant.now());
            alertRepository.save(e);
            auditService.record("SECURITY_ALERT_REOPENED", actor, "SecurityAlert",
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
        SecurityAlertEntity e = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Security alert not found"));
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
            String cve = e.getCveId() == null ? "" : e.getCveId().toLowerCase(Locale.ROOT);
            String pkg = e.getPackageName() == null ? "" : e.getPackageName().toLowerCase(Locale.ROOT);
            for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
                if (matched.size() >= limit) break;
                boolean hit = false;
                if (!cve.isBlank() && f.getCveId() != null
                        && cve.equalsIgnoreCase(f.getCveId())) hit = true;
                if (!pkg.isBlank() && f.getPackageName() != null
                        && pkg.equalsIgnoreCase(f.getPackageName())) hit = true;
                if (hit) matched.add(f.getId().toString());
            }
        }

        if (!dryRun) {
            Set<String> merged = new LinkedHashSet<>(parseIds(e.getFindingIdsJson()));
            merged.addAll(matched);
            e.setFindingIdsJson(toJson(new ArrayList<>(merged)));
            e.setUpdatedAt(Instant.now());
            alertRepository.save(e);
            auditService.record("SECURITY_ALERT_LINKED", actor, "SecurityAlert",
                    id.toString(), "linked=" + matched.size(), tenantId);
        }

        Map<String, Object> out = toView(e);
        out.put("dryRun", dryRun);
        out.put("matched", matched.size());
        out.put("findingIds", matched);
        out.put("cue", dryRun
                ? "Link-findings dry-run — set dryRun:false to persist"
                : "Alert linked to VulnScan findings (CVE/package match)");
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
        // Wave 78 — expand org / orgs into repos
        List<String> orgs = new ArrayList<>();
        if (body != null && body.get("org") != null && !String.valueOf(body.get("org")).isBlank()) {
            orgs.add(String.valueOf(body.get("org")).trim());
        }
        if (body != null && body.get("orgs") instanceof List<?> list) {
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) orgs.add(String.valueOf(o).trim());
            }
        }
        if (!orgs.isEmpty()) {
            repos.addAll(multiOrgAutoPrService.expandOrgRepos(orgs, tenantId));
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
            if (repos.isEmpty() && listed.get("ownerRepo") != null
                    && String.valueOf(listed.get("ownerRepo")).contains("/")) {
                repos.add(String.valueOf(listed.get("ownerRepo")));
            }
        } catch (Exception ignored) {
        }
        return repos;
    }

    private List<Map<String, Object>> seedAlerts(List<String> repos, int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        String[][] samples = {
                {"CVE-2024-1234", "GHSA-xxxx-yyyy-zzzz", "lodash", "npm", "HIGH", "package-lock.json", "<4.17.21", "4.17.21"},
                {"CVE-2023-5678", "GHSA-aaaa-bbbb-cccc", "log4j-core", "maven", "CRITICAL", "pom.xml", "<2.17.1", "2.17.1"},
                {"CVE-2022-9999", "GHSA-dddd-eeee-ffff", "requests", "pip", "MEDIUM", "requirements.txt", "<2.31.0", "2.31.0"},
        };
        int n = 0;
        for (String repo : repos) {
            for (String[] s : samples) {
                if (n >= limit) return out;
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("ownerRepo", repo);
                row.put("githubAlertNumber", 1000 + n + 1);
                row.put("githubAlertUrl", "https://github.com/" + repo + "/security/dependabot/" + (1000 + n + 1));
                row.put("cveId", s[0]);
                row.put("ghsaId", s[1]);
                row.put("packageName", s[2]);
                row.put("ecosystem", s[3]);
                row.put("severity", s[4]);
                row.put("state", "OPEN");
                row.put("manifestPath", s[5]);
                row.put("vulnerableRange", s[6]);
                row.put("firstPatched", s[7]);
                out.add(row);
                n++;
            }
        }
        return out;
    }

    private SecurityAlertEntity upsertFromSeed(Map<String, Object> seed, UUID tenantId) {
        return upsertFromNormalized(seed, tenantId, null);
    }

    private SecurityAlertEntity upsertFromNormalized(Map<String, Object> n, UUID tenantId,
                                                     Map<String, Object> raw) {
        String ownerRepo = String.valueOf(n.get("ownerRepo"));
        Integer num = n.get("githubAlertNumber") instanceof Number x
                ? x.intValue()
                : Integer.parseInt(String.valueOf(n.get("githubAlertNumber")));
        SecurityAlertEntity e = alertRepository.findByOwnerRepoAndGithubAlertNumber(ownerRepo, num)
                .orElseGet(SecurityAlertEntity::new);
        boolean isNew = e.getId() == null;
        if (isNew) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setTenantId(tenantId);
        }
        e.setOwnerRepo(ownerRepo);
        e.setOrgLogin(MultiOrgAutoPrService.orgFromOwnerRepo(ownerRepo));
        e.setGithubAlertNumber(num);
        e.setGithubAlertUrl(str(n, "githubAlertUrl"));
        e.setGhsaId(str(n, "ghsaId"));
        e.setCveId(str(n, "cveId"));
        e.setPackageName(str(n, "packageName"));
        e.setEcosystem(str(n, "ecosystem"));
        e.setSeverity(normalizeSeverity(str(n, "severity")));
        e.setState(normalizeState(str(n, "state")));
        e.setManifestPath(str(n, "manifestPath"));
        e.setVulnerableRange(str(n, "vulnerableRange"));
        e.setFirstPatched(str(n, "firstPatched"));
        if (str(n, "dismissedReason") != null) e.setDismissedReason(str(n, "dismissedReason"));
        e.setLastSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        if (raw != null) {
            try {
                String json = MAPPER.writeValueAsString(raw);
                e.setRawJson(json.length() > 8192 ? json.substring(0, 8192) : json);
            } catch (Exception ignored) {
            }
        }
        return alertRepository.save(e);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> normalizeGithub(String ownerRepo, Map<String, Object> alert) {
        Map<String, Object> n = new LinkedHashMap<>();
        n.put("ownerRepo", ownerRepo);
        n.put("githubAlertNumber", alert.get("number"));
        n.put("githubAlertUrl", alert.get("html_url") != null ? alert.get("html_url") : alert.get("url"));
        n.put("state", normalizeState(String.valueOf(alert.getOrDefault("state", "open"))));
        n.put("dismissedReason", alert.get("dismissed_reason"));
        Object dep = alert.get("dependency");
        if (dep instanceof Map<?, ?> d) {
            n.put("manifestPath", d.get("manifest_path"));
            Object pkg = d.get("package");
            if (pkg instanceof Map<?, ?> p) {
                n.put("packageName", p.get("name"));
                n.put("ecosystem", p.get("ecosystem"));
            }
        }
        Object adv = alert.get("security_advisory");
        if (adv instanceof Map<?, ?> a) {
            n.put("ghsaId", a.get("ghsa_id"));
            n.put("severity", a.get("severity"));
            Object ids = a.get("identifiers");
            if (ids instanceof List<?> list) {
                for (Object o : list) {
                    if (o instanceof Map<?, ?> id) {
                        if ("CVE".equalsIgnoreCase(String.valueOf(id.get("type")))) {
                            n.put("cveId", id.get("value"));
                            break;
                        }
                    }
                }
            }
        }
        Object vuln = alert.get("security_vulnerability");
        if (vuln instanceof Map<?, ?> v) {
            n.put("vulnerableRange", v.get("vulnerable_version_range"));
            Object first = v.get("first_patched_version");
            if (first instanceof Map<?, ?> fp) {
                n.put("firstPatched", fp.get("identifier"));
            } else if (first != null) {
                n.put("firstPatched", first);
            }
            if (n.get("packageName") == null) {
                Object pkg = v.get("package");
                if (pkg instanceof Map<?, ?> p) {
                    n.put("packageName", p.get("name"));
                    n.put("ecosystem", p.get("ecosystem"));
                }
            }
        }
        return n;
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> fetchGithubAlerts(String ownerRepo, String token, int perPage)
            throws Exception {
        String url = "https://api.github.com/repos/" + ownerRepo
                + "/dependabot/alerts?state=open,dismissed,fixed&per_page=" + perPage;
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
        String url = "https://api.github.com/repos/" + ownerRepo + "/dependabot/alerts/" + number;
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

    private void ensureOrgLogin(SecurityAlertEntity e) {
        if (e.getOrgLogin() == null || e.getOrgLogin().isBlank()) {
            e.setOrgLogin(MultiOrgAutoPrService.orgFromOwnerRepo(e.getOwnerRepo()));
        }
    }

    private Map<String, Object> toView(SecurityAlertEntity e) {
        ensureOrgLogin(e);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("ownerRepo", e.getOwnerRepo());
        m.put("orgLogin", e.getOrgLogin());
        m.put("githubAlertNumber", e.getGithubAlertNumber());
        m.put("githubAlertUrl", e.getGithubAlertUrl());
        m.put("ghsaId", e.getGhsaId());
        m.put("cveId", e.getCveId());
        m.put("packageName", e.getPackageName());
        m.put("ecosystem", e.getEcosystem());
        m.put("severity", e.getSeverity());
        m.put("state", e.getState());
        m.put("dismissedReason", e.getDismissedReason());
        m.put("dismissedComment", e.getDismissedComment());
        m.put("dismissedAt", e.getDismissedAt() == null ? null : e.getDismissedAt().toString());
        m.put("dismissedBy", e.getDismissedBy());
        m.put("manifestPath", e.getManifestPath());
        m.put("vulnerableRange", e.getVulnerableRange());
        m.put("firstPatched", e.getFirstPatched());
        m.put("findingIds", parseIds(e.getFindingIdsJson()));
        m.put("fixPrId", e.getFixPrId() == null ? null : e.getFixPrId().toString());
        m.put("lastSyncedAt", e.getLastSyncedAt() == null ? null : e.getLastSyncedAt().toString());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        return m;
    }

    private static String normalizeState(String raw) {
        if (raw == null || raw.isBlank()) return "OPEN";
        String s = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_');
        if ("AUTO_DISMISSED".equals(s) || STATES.contains(s)) return s;
        return switch (s.toLowerCase(Locale.ROOT)) {
            case "open" -> "OPEN";
            case "dismissed" -> "DISMISSED";
            case "fixed" -> "FIXED";
            case "auto_dismissed" -> "AUTO_DISMISSED";
            default -> "OPEN";
        };
    }

    private static String normalizeSeverity(String raw) {
        if (raw == null || raw.isBlank()) return "UNKNOWN";
        String s = raw.trim().toUpperCase(Locale.ROOT);
        return switch (s) {
            case "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN" -> s;
            default -> s;
        };
    }

    private static String firstEnv(String... keys) {
        for (String k : keys) {
            String v = System.getenv(k);
            if (v != null && !v.isBlank()) return v;
        }
        return "";
    }

    private static String str(Map<String, Object> m, String key) {
        if (m == null || m.get(key) == null) return null;
        String s = String.valueOf(m.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static List<String> parseIds(String json) {
        List<String> out = new ArrayList<>();
        if (json == null || json.isBlank()) return out;
        try {
            List<String> parsed = MAPPER.readValue(json, new TypeReference<List<String>>() {});
            out.addAll(parsed);
        } catch (Exception e) {
            for (String part : json.replace("[", "").replace("]", "").replace("\"", "").split(",")) {
                String s = part.trim();
                if (!s.isBlank()) out.add(s);
            }
        }
        return out;
    }

    private static String toJson(List<String> ids) {
        try {
            return MAPPER.writeValueAsString(ids);
        } catch (Exception e) {
            return "[]";
        }
    }
}
