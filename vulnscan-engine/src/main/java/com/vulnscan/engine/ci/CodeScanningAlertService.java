package com.vulnscan.engine.ci;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.CodeScanningAlertEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CodeScanningAlertRepository;
import com.vulnscan.core.repository.FindingRepository;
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
 * Wave 65 — GitHub Code Scanning alerts inbox (GHAS lite).
 * Mirrors GET/PATCH /repos/{owner}/{repo}/code-scanning/alerts.
 */
@Service
public class CodeScanningAlertService {

    private static final Set<String> STATES = Set.of("OPEN", "DISMISSED", "FIXED", "CLOSED");
    /** GitHub Code Scanning dismiss reasons (exact strings). */
    private static final Set<String> DISMISS_REASONS = Set.of(
            "false positive", "won't fix", "used in tests");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final CodeScanningAlertRepository alertRepository;
    private final FindingRepository findingRepository;
    private final ContinuousAutoPrService continuousAutoPrService;
    private final AuditService auditService;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public CodeScanningAlertService(CodeScanningAlertRepository alertRepository,
                                    FindingRepository findingRepository,
                                    @Lazy ContinuousAutoPrService continuousAutoPrService,
                                    AuditService auditService) {
        this.alertRepository = alertRepository;
        this.findingRepository = findingRepository;
        this.continuousAutoPrService = continuousAutoPrService;
        this.auditService = auditService;
    }

    public Map<String, Object> list(String state, String severity, String ownerRepo,
                                    String tool, String ruleId, int limit) {
        int lim = Math.max(1, Math.min(limit <= 0 ? 50 : limit, 200));
        List<CodeScanningAlertEntity> all = alertRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc();
        List<Map<String, Object>> items = new ArrayList<>();
        Map<String, Long> byState = new LinkedHashMap<>();
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        for (CodeScanningAlertEntity e : all) {
            byState.merge(e.getState() == null ? "UNKNOWN" : e.getState(), 1L, Long::sum);
            bySeverity.merge(e.getRuleSeverity() == null ? "UNKNOWN" : e.getRuleSeverity(), 1L, Long::sum);
            if (state != null && !state.isBlank() && !state.equalsIgnoreCase(e.getState())) continue;
            if (severity != null && !severity.isBlank()
                    && !severity.equalsIgnoreCase(e.getRuleSeverity())) continue;
            if (ownerRepo != null && !ownerRepo.isBlank()
                    && !ownerRepo.equalsIgnoreCase(e.getOwnerRepo())) continue;
            if (tool != null && !tool.isBlank()
                    && (e.getToolName() == null || !tool.equalsIgnoreCase(e.getToolName()))) continue;
            if (ruleId != null && !ruleId.isBlank()
                    && (e.getRuleId() == null || !ruleId.equalsIgnoreCase(e.getRuleId()))) continue;
            if (items.size() < lim) items.add(toView(e));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("total", all.size());
        out.put("byState", byState);
        out.put("bySeverity", bySeverity);
        out.put("items", items);
        out.put("dismissReasons", DISMISS_REASONS);
        out.put("cue", "GitHub Code Scanning alerts inbox — GHAS lite (Wave 65)");
        return out;
    }

    public Map<String, Object> get(UUID id) {
        CodeScanningAlertEntity e = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Code scanning alert not found"));
        Map<String, Object> out = toView(e);
        out.put("cue", "Code Scanning alert detail");
        return out;
    }

    public Map<String, Object> summary() {
        Map<String, Object> listed = list(null, null, null, null, null, 20);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", listed.get("total"));
        out.put("byState", listed.get("byState"));
        out.put("bySeverity", listed.get("bySeverity"));
        out.put("open", alertRepository.countByState("OPEN"));
        out.put("recent", listed.get("items"));
        out.put("cue", "Code Scanning alerts inbox summary");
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
            auditService.record("CODE_SCANNING_ALERTS_SYNCED", actor, "CodeScanningAlert",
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
                : "Code Scanning alerts synced into inbox");
        return out;
    }

    @Transactional
    public Map<String, Object> dismiss(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        CodeScanningAlertEntity e = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Code scanning alert not found"));
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String reason = body == null ? null : str(body, "dismissedReason");
        if (reason == null) reason = body == null ? null : str(body, "reason");
        reason = normalizeDismissReason(reason);
        if (reason == null || !DISMISS_REASONS.contains(reason)) {
            throw new IllegalArgumentException(
                    "dismissedReason required: false positive | won't fix | used in tests");
        }
        String comment = body == null ? null : str(body, "dismissedComment");
        if (comment != null && comment.length() > 280) comment = comment.substring(0, 280);

        boolean pushGithub = body != null && body.get("pushGithub") != null
                && Boolean.parseBoolean(String.valueOf(body.get("pushGithub")));
        String githubDetail = null;
        if (pushGithub && e.getGithubAlertNumber() != null) {
            String token = firstEnv("GITHUB_TOKEN", "GH_TOKEN");
            if (token != null && !token.isBlank()) {
                try {
                    Map<String, Object> patch = new LinkedHashMap<>();
                    patch.put("state", "dismissed");
                    patch.put("dismissed_reason", reason);
                    if (comment != null) patch.put("dismissed_comment", comment);
                    githubDetail = patchGithubAlert(e.getOwnerRepo(), e.getGithubAlertNumber(), token, patch);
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
            auditService.record("CODE_SCANNING_ALERT_DISMISSED", actor, "CodeScanningAlert",
                    id.toString(), reason, tenantId);
        }

        Map<String, Object> out = toView(e);
        out.put("dryRun", dryRun);
        out.put("wouldDismiss", dryRun);
        out.put("githubDetail", githubDetail);
        out.put("cue", dryRun
                ? "Dismiss dry-run — omit dryRun or set false to persist"
                : "Alert dismissed (Code Scanning reason: " + reason + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> reopen(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        CodeScanningAlertEntity e = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Code scanning alert not found"));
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
            auditService.record("CODE_SCANNING_ALERT_REOPENED", actor, "CodeScanningAlert",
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
        CodeScanningAlertEntity e = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Code scanning alert not found"));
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
            String rule = e.getRuleId() == null ? "" : e.getRuleId().toLowerCase(Locale.ROOT);
            String path = e.getLocationPath() == null ? "" : e.getLocationPath().toLowerCase(Locale.ROOT);
            for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
                if (matched.size() >= limit) break;
                boolean hit = false;
                String title = f.getTitle() == null ? "" : f.getTitle().toLowerCase(Locale.ROOT);
                String loc = f.getLocation() == null ? "" : f.getLocation().toLowerCase(Locale.ROOT);
                String sub = f.getSubCategory() == null ? "" : f.getSubCategory().toLowerCase(Locale.ROOT);
                if (!rule.isBlank() && (title.contains(rule) || sub.contains(rule)
                        || rule.contains(sub) && !sub.isBlank())) hit = true;
                if (!path.isBlank() && loc.contains(path)) hit = true;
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
            auditService.record("CODE_SCANNING_ALERT_LINKED", actor, "CodeScanningAlert",
                    id.toString(), "linked=" + matched.size(), tenantId);
        }

        Map<String, Object> out = toView(e);
        out.put("dryRun", dryRun);
        out.put("matched", matched.size());
        out.put("findingIds", matched);
        out.put("cue", dryRun
                ? "Link-findings dry-run — set dryRun:false to persist"
                : "Alert linked to VulnScan findings (rule/path match)");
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
                {"java/sql-injection", "ERROR", "CodeQL", "src/main/java/App.java", "42"},
                {"javascript/xss", "WARNING", "CodeQL", "web/app.js", "18"},
                {"java/hardcoded-credentials", "ERROR", "Semgrep", "src/Config.java", "7"},
        };
        int n = 0;
        for (String repo : repos) {
            for (String[] s : samples) {
                if (n >= limit) return out;
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("ownerRepo", repo);
                row.put("githubAlertNumber", 2000 + n + 1);
                row.put("githubAlertUrl", "https://github.com/" + repo + "/security/code-scanning/" + (2000 + n + 1));
                row.put("ruleId", s[0]);
                row.put("ruleSeverity", mapSeverity(s[1]));
                row.put("toolName", s[2]);
                row.put("state", "OPEN");
                row.put("locationPath", s[3]);
                row.put("locationStartLine", Integer.parseInt(s[4]));
                row.put("commitSha", "abc" + (1000 + n));
                out.add(row);
                n++;
            }
        }
        return out;
    }

    private CodeScanningAlertEntity upsertFromNormalized(Map<String, Object> n, UUID tenantId,
                                                         Map<String, Object> raw) {
        String ownerRepo = String.valueOf(n.get("ownerRepo"));
        Integer num = n.get("githubAlertNumber") instanceof Number x
                ? x.intValue()
                : Integer.parseInt(String.valueOf(n.get("githubAlertNumber")));
        CodeScanningAlertEntity e = alertRepository.findByOwnerRepoAndGithubAlertNumber(ownerRepo, num)
                .orElseGet(CodeScanningAlertEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setTenantId(tenantId);
        }
        e.setOwnerRepo(ownerRepo);
        e.setGithubAlertNumber(num);
        e.setGithubAlertUrl(str(n, "githubAlertUrl"));
        e.setRuleId(str(n, "ruleId"));
        e.setRuleSeverity(normalizeSeverity(str(n, "ruleSeverity")));
        e.setToolName(str(n, "toolName"));
        e.setState(normalizeState(str(n, "state")));
        e.setLocationPath(str(n, "locationPath"));
        if (n.get("locationStartLine") instanceof Number ln) {
            e.setLocationStartLine(ln.intValue());
        }
        e.setCommitSha(str(n, "commitSha"));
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
        Object rule = alert.get("rule");
        if (rule instanceof Map<?, ?> r) {
            n.put("ruleId", r.get("id") != null ? r.get("id") : r.get("name"));
            Object sev = r.get("security_severity_level");
            if (sev == null) sev = r.get("severity");
            n.put("ruleSeverity", mapSeverity(sev == null ? null : String.valueOf(sev)));
        }
        Object tool = alert.get("tool");
        if (tool instanceof Map<?, ?> t) {
            n.put("toolName", t.get("name"));
        }
        Object most = alert.get("most_recent_instance");
        if (most instanceof Map<?, ?> m) {
            n.put("commitSha", m.get("commit_sha"));
            Object loc = m.get("location");
            if (loc instanceof Map<?, ?> l) {
                n.put("locationPath", l.get("path"));
                Object line = l.get("start_line");
                if (line instanceof Number ln) n.put("locationStartLine", ln.intValue());
            }
        }
        return n;
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> fetchGithubAlerts(String ownerRepo, String token, int perPage)
            throws Exception {
        String url = "https://api.github.com/repos/" + ownerRepo
                + "/code-scanning/alerts?state=open&per_page=" + perPage;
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
        String url = "https://api.github.com/repos/" + ownerRepo + "/code-scanning/alerts/" + number;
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

    private Map<String, Object> toView(CodeScanningAlertEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("ownerRepo", e.getOwnerRepo());
        m.put("githubAlertNumber", e.getGithubAlertNumber());
        m.put("githubAlertUrl", e.getGithubAlertUrl());
        m.put("ruleId", e.getRuleId());
        m.put("severity", e.getRuleSeverity());
        m.put("ruleSeverity", e.getRuleSeverity());
        m.put("toolName", e.getToolName());
        m.put("state", e.getState());
        m.put("dismissedReason", e.getDismissedReason());
        m.put("dismissedComment", e.getDismissedComment());
        m.put("dismissedAt", e.getDismissedAt() == null ? null : e.getDismissedAt().toString());
        m.put("dismissedBy", e.getDismissedBy());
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
        String s = raw.trim().toUpperCase(Locale.ROOT);
        if (STATES.contains(s)) return s;
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "open" -> "OPEN";
            case "dismissed" -> "DISMISSED";
            case "fixed" -> "FIXED";
            case "closed" -> "CLOSED";
            default -> "OPEN";
        };
    }

    private static String normalizeSeverity(String raw) {
        if (raw == null || raw.isBlank()) return "UNKNOWN";
        return mapSeverity(raw);
    }

    private static String mapSeverity(String raw) {
        if (raw == null || raw.isBlank()) return "UNKNOWN";
        String s = raw.trim().toUpperCase(Locale.ROOT).replace(' ', '_');
        return switch (s) {
            case "CRITICAL", "ERROR", "HIGH" -> s.equals("ERROR") ? "HIGH" : (s.equals("CRITICAL") ? "CRITICAL" : "HIGH");
            case "MEDIUM", "WARNING", "MODERATE" -> "MEDIUM";
            case "LOW", "NOTE", "INFO" -> s.equals("NOTE") || s.equals("INFO") ? "LOW" : "LOW";
            default -> s;
        };
    }

    private static String normalizeDismissReason(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String s = raw.trim().toLowerCase(Locale.ROOT).replace('_', ' ').replace('-', ' ');
        if ("falsepositive".equals(s.replace(" ", ""))) return "false positive";
        if ("wontfix".equals(s.replace(" ", "")) || "won't fix".equals(s)) return "won't fix";
        if ("usedintests".equals(s.replace(" ", "")) || "used in tests".equals(s)) return "used in tests";
        if (DISMISS_REASONS.contains(s)) return s;
        return s;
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
            out.addAll(MAPPER.readValue(json, new TypeReference<List<String>>() {}));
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
