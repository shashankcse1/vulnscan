package com.vulnscan.engine.ci;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SonarIssueEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.SonarIssueRepository;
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
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 74 — Sonar Issues inbox lite (BUG / VULNERABILITY / CODE_SMELL).
 * Mirrors SonarQube issues search + transitions (confirm / resolve / reopen).
 * Still not SonarQube Issues SaaS / SQALE product.
 */
@Service
public class SonarIssueService {

    private static final Set<String> STATUSES = Set.of("OPEN", "CONFIRMED", "REOPENED", "RESOLVED", "CLOSED");
    private static final Set<String> RESOLUTIONS = Set.of("FALSE_POSITIVE", "WONTFIX", "FIXED", "REMOVED");
    private static final Set<String> TYPES = Set.of("BUG", "VULNERABILITY", "CODE_SMELL");
    private static final Set<String> SEVERITIES = Set.of("BLOCKER", "CRITICAL", "MAJOR", "MINOR", "INFO");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final SonarIssueRepository issueRepository;
    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public SonarIssueService(SonarIssueRepository issueRepository,
                             FindingRepository findingRepository,
                             AuditService auditService) {
        this.issueRepository = issueRepository;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    public Map<String, Object> list(String status, String issueType, String severity,
                                    String projectKey, int limit) {
        int lim = Math.max(1, Math.min(limit <= 0 ? 50 : limit, 200));
        List<SonarIssueEntity> all = issueRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc();
        List<Map<String, Object>> items = new ArrayList<>();
        Map<String, Long> byStatus = new LinkedHashMap<>();
        Map<String, Long> byType = new LinkedHashMap<>();
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        for (SonarIssueEntity e : all) {
            byStatus.merge(e.getStatus() == null ? "UNKNOWN" : e.getStatus(), 1L, Long::sum);
            byType.merge(e.getIssueType() == null ? "UNKNOWN" : e.getIssueType(), 1L, Long::sum);
            bySeverity.merge(e.getSeverity() == null ? "UNKNOWN" : e.getSeverity(), 1L, Long::sum);
            if (status != null && !status.isBlank() && !status.equalsIgnoreCase(e.getStatus())) continue;
            if (issueType != null && !issueType.isBlank()
                    && (e.getIssueType() == null || !issueType.equalsIgnoreCase(e.getIssueType()))) continue;
            if (severity != null && !severity.isBlank()
                    && (e.getSeverity() == null || !severity.equalsIgnoreCase(e.getSeverity()))) continue;
            if (projectKey != null && !projectKey.isBlank()
                    && !projectKey.equalsIgnoreCase(e.getProjectKey())) continue;
            if (items.size() < lim) items.add(toView(e));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("total", all.size());
        out.put("byStatus", byStatus);
        out.put("byType", byType);
        out.put("bySeverity", bySeverity);
        out.put("items", items);
        out.put("statuses", STATUSES);
        out.put("resolutions", RESOLUTIONS);
        out.put("types", TYPES);
        out.put("cue", "Sonar Issues inbox lite (Wave 74) — not SonarQube Issues SaaS");
        return out;
    }

    public Map<String, Object> get(UUID id) {
        SonarIssueEntity e = issueRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Sonar issue not found"));
        Map<String, Object> out = toView(e);
        out.put("cue", "Sonar issue detail");
        return out;
    }

    public Map<String, Object> summary() {
        Map<String, Object> listed = list(null, null, null, null, 20);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", listed.get("total"));
        out.put("byStatus", listed.get("byStatus"));
        out.put("byType", listed.get("byType"));
        out.put("bySeverity", listed.get("bySeverity"));
        out.put("open", issueRepository.countByStatus("OPEN")
                + issueRepository.countByStatus("CONFIRMED")
                + issueRepository.countByStatus("REOPENED"));
        out.put("resolved", issueRepository.countByStatus("RESOLVED")
                + issueRepository.countByStatus("CLOSED"));
        out.put("recent", listed.get("items"));
        out.put("cue", "Sonar Issues inbox summary");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && body.get("forceSeed") != null
                && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        boolean fromFindings = body == null || body.get("fromFindings") == null
                || Boolean.parseBoolean(String.valueOf(body.get("fromFindings")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }
        String projectKey = body == null ? null : str(body, "projectKey");
        if (projectKey == null) projectKey = body == null ? null : str(body, "ownerRepo");
        if (projectKey == null || projectKey.isBlank()) projectKey = "acme/demo";

        List<Map<String, Object>> upserted = new ArrayList<>();
        List<Map<String, Object>> preview = new ArrayList<>();
        String mode;

        String sonarToken = firstEnv("SONAR_TOKEN", "SONARQUBE_TOKEN");
        String sonarUrl = firstEnv("SONAR_URL", "SONARQUBE_URL");
        if (sonarUrl == null || sonarUrl.isBlank()) sonarUrl = "http://localhost:9000";

        if (forceSeed) {
            mode = "forceSeed";
            for (Map<String, Object> seed : seedIssues(projectKey, limit)) {
                preview.add(seed);
                if (!dryRun) upserted.add(toView(upsertFromNormalized(seed, tenantId)));
            }
        } else if (sonarToken != null && !sonarToken.isBlank()) {
            mode = "sonar";
            try {
                List<Map<String, Object>> remote = fetchSonarIssues(sonarUrl, sonarToken, projectKey, limit);
                for (Map<String, Object> h : remote) {
                    Map<String, Object> normalized = normalizeSonar(projectKey, h);
                    preview.add(normalized);
                    if (!dryRun) upserted.add(toView(upsertFromNormalized(normalized, tenantId)));
                }
            } catch (Exception ex) {
                preview.add(Map.of("projectKey", projectKey, "error", String.valueOf(ex.getMessage())));
            }
            if (preview.isEmpty() || (preview.size() == 1 && preview.get(0).containsKey("error"))) {
                mode = "seed(empty-sonar)";
                preview.clear();
                for (Map<String, Object> seed : seedIssues(projectKey, Math.min(limit, 4))) {
                    preview.add(seed);
                    if (!dryRun) upserted.add(toView(upsertFromNormalized(seed, tenantId)));
                }
            }
        } else if (fromFindings) {
            mode = "fromFindings";
            List<Map<String, Object>> derived = deriveFromFindings(projectKey, limit);
            if (derived.isEmpty()) {
                mode = "seed(no-findings)";
                derived = seedIssues(projectKey, Math.min(limit, 4));
            }
            for (Map<String, Object> row : derived) {
                preview.add(row);
                if (!dryRun) upserted.add(toView(upsertFromNormalized(row, tenantId)));
            }
        } else {
            mode = "seed(default)";
            for (Map<String, Object> seed : seedIssues(projectKey, Math.min(limit, 4))) {
                preview.add(seed);
                if (!dryRun) upserted.add(toView(upsertFromNormalized(seed, tenantId)));
            }
        }

        if (!dryRun && !upserted.isEmpty()) {
            auditService.record("SONAR_ISSUES_SYNCED", actor, "SonarIssue",
                    null, "upserted=" + upserted.size() + " mode=" + mode, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("projectKey", projectKey);
        out.put("checked", preview.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? preview : upserted);
        out.put("cue", dryRun
                ? "Sync dry-run — set dryRun:false to persist; forceSeed=true for lab without Sonar"
                : "Sonar Issues synced into inbox");
        return out;
    }

    @Transactional
    public Map<String, Object> confirm(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        SonarIssueEntity e = require(id);
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        if (!dryRun) {
            e.setStatus("CONFIRMED");
            e.setResolution(null);
            e.setResolvedAt(null);
            e.setResolvedBy(null);
            e.setResolveComment(null);
            e.setUpdatedAt(Instant.now());
            issueRepository.save(e);
            auditService.record("SONAR_ISSUE_CONFIRMED", actor, "SonarIssue", id.toString(), null, tenantId);
        }
        Map<String, Object> out = toView(e);
        out.put("dryRun", dryRun);
        out.put("cue", dryRun ? "Confirm dry-run" : "Issue confirmed");
        return out;
    }

    @Transactional
    public Map<String, Object> resolve(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        SonarIssueEntity e = require(id);
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String resolution = body == null ? null : str(body, "resolution");
        resolution = normalizeResolution(resolution);
        if (resolution == null || !RESOLUTIONS.contains(resolution)) {
            throw new IllegalArgumentException(
                    "resolution required: FALSE_POSITIVE | WONTFIX | FIXED | REMOVED");
        }
        String comment = body == null ? null : str(body, "comment");
        if (comment == null) comment = body == null ? null : str(body, "resolveComment");
        if (comment != null && comment.length() > 480) comment = comment.substring(0, 480);

        if (!dryRun) {
            e.setStatus("RESOLVED");
            e.setResolution(resolution);
            e.setResolveComment(comment);
            e.setResolvedAt(Instant.now());
            e.setResolvedBy(actor);
            e.setUpdatedAt(Instant.now());
            issueRepository.save(e);
            auditService.record("SONAR_ISSUE_RESOLVED", actor, "SonarIssue",
                    id.toString(), resolution, tenantId);
        }
        Map<String, Object> out = toView(e);
        out.put("dryRun", dryRun);
        out.put("wouldResolve", dryRun);
        out.put("cue", dryRun ? "Resolve dry-run" : "Issue resolved as " + resolution);
        return out;
    }

    @Transactional
    public Map<String, Object> reopen(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        SonarIssueEntity e = require(id);
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        if (!dryRun) {
            e.setStatus("REOPENED");
            e.setResolution(null);
            e.setResolveComment(null);
            e.setResolvedAt(null);
            e.setResolvedBy(null);
            e.setUpdatedAt(Instant.now());
            issueRepository.save(e);
            auditService.record("SONAR_ISSUE_REOPENED", actor, "SonarIssue", id.toString(), null, tenantId);
        }
        Map<String, Object> out = toView(e);
        out.put("dryRun", dryRun);
        out.put("cue", dryRun ? "Reopen dry-run" : "Issue reopened");
        return out;
    }

    @Transactional
    public Map<String, Object> linkFindings(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        SonarIssueEntity e = require(id);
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
            String path = e.getFilePath() == null ? "" : e.getFilePath().toLowerCase(Locale.ROOT);
            String rule = e.getRuleKey() == null ? "" : e.getRuleKey().toLowerCase(Locale.ROOT);
            String msg = e.getMessage() == null ? "" : e.getMessage().toLowerCase(Locale.ROOT);
            for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
                if (matched.size() >= limit) break;
                boolean code = f.getCategory() == FindingCategory.SAST
                        || f.getCategory() == FindingCategory.SECRET
                        || f.getCategory() == FindingCategory.INFO;
                String title = f.getTitle() == null ? "" : f.getTitle().toLowerCase(Locale.ROOT);
                String loc = f.getLocation() == null ? "" : f.getLocation().toLowerCase(Locale.ROOT);
                String sub = f.getSubCategory() == null ? "" : f.getSubCategory().toLowerCase(Locale.ROOT);
                boolean hit = false;
                if (!path.isBlank() && loc.contains(path.replace('\\', '/'))) hit = true;
                if (!rule.isBlank() && (title.contains(rule) || sub.contains(rule))) hit = true;
                if (!msg.isBlank() && title.contains(msg.substring(0, Math.min(20, msg.length())))) hit = true;
                if (code && path.isBlank() && matched.size() < 3) hit = true;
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
            issueRepository.save(e);
            auditService.record("SONAR_ISSUE_LINKED", actor, "SonarIssue",
                    id.toString(), "linked=" + matched.size(), tenantId);
        }

        Map<String, Object> out = toView(e);
        out.put("dryRun", dryRun);
        out.put("matchedFindingIds", matched);
        out.put("matchedCount", matched.size());
        out.put("cue", dryRun ? "Link-findings dry-run" : "Linked " + matched.size() + " finding(s)");
        return out;
    }

    private List<Map<String, Object>> deriveFromFindings(String projectKey, int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
            if (out.size() >= limit) break;
            if (f.getCategory() != FindingCategory.SAST
                    && f.getCategory() != FindingCategory.SECRET
                    && f.getCategory() != FindingCategory.INFO) continue;
            IssueHint hint = classifyFinding(f);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("projectKey", projectKey);
            row.put("ruleKey", hint.ruleKey());
            row.put("message", f.getTitle() == null ? hint.ruleKey() : f.getTitle());
            row.put("issueType", hint.type());
            row.put("severity", hint.severity());
            row.put("status", "OPEN");
            row.put("effort", hint.effort());
            String loc = f.getLocation() == null ? "" : f.getLocation();
            String path = loc;
            Integer line = null;
            int colon = loc.lastIndexOf(':');
            if (colon > 0) {
                path = loc.substring(0, colon);
                try {
                    line = Integer.parseInt(loc.substring(colon + 1).replaceAll("[^0-9].*", ""));
                } catch (Exception ignored) {
                }
            }
            row.put("filePath", path);
            row.put("lineNumber", line);
            row.put("language", f.getLanguage());
            row.put("componentKey", projectKey + ":" + path);
            row.put("tags", hint.tags());
            row.put("fingerprint", "finding|" + (f.getFingerprint() != null ? f.getFingerprint() : f.getId()));
            row.put("findingIds", List.of(f.getId().toString()));
            if (f.getScanJob() != null) row.put("scanJobId", f.getScanJob().getId().toString());
            out.add(row);
        }
        return out;
    }

    private IssueHint classifyFinding(FindingEntity f) {
        String title = (f.getTitle() == null ? "" : f.getTitle()).toLowerCase(Locale.ROOT);
        String cwe = (f.getCweId() == null ? "" : f.getCweId()).toLowerCase(Locale.ROOT);
        String blob = title + " " + cwe;
        String sev = mapSeverity(f.getSeverity());
        if (f.getCategory() == FindingCategory.SECRET
                || blob.contains("password") || blob.contains("injection") || blob.contains("xss")
                || blob.contains("cwe-")) {
            return new IssueHint("java:S2068", "VULNERABILITY", sev, "30min", List.of("security", "cwe"));
        }
        if (blob.contains("null") || blob.contains("npe") || blob.contains("exception")
                || blob.contains("bug")) {
            return new IssueHint("java:S2259", "BUG", sev, "10min", List.of("bug", "cert"));
        }
        return new IssueHint("java:S106", "CODE_SMELL", sev.isBlank() ? "MINOR" : sev, "5min",
                List.of("convention", "clumsy"));
    }

    private static String mapSeverity(Severity s) {
        if (s == null) return "MAJOR";
        return switch (s) {
            case CRITICAL -> "BLOCKER";
            case HIGH -> "CRITICAL";
            case MEDIUM -> "MAJOR";
            case LOW -> "MINOR";
            case INFO -> "INFO";
        };
    }

    private List<Map<String, Object>> seedIssues(String projectKey, int limit) {
        Object[][] seeds = {
                {"java:S2259", "A \"NullPointerException\" could be thrown; \"obj\" is nullable here.",
                        "BUG", "MAJOR", "10min", "src/main/java/com/acme/UserService.java", 64, "java",
                        "bug,cert"},
                {"java:S106", "Replace this use of System.out by a logger.",
                        "CODE_SMELL", "MINOR", "5min", "src/main/java/com/acme/Boot.java", 12, "java",
                        "convention"},
                {"java:S2068", "\"password\" detected in this expression, review this potentially hard-coded credential.",
                        "VULNERABILITY", "BLOCKER", "30min", "src/main/java/com/acme/AuthConfig.java", 42, "java",
                        "cwe,owasp-a2"},
                {"javascript:S3776", "Refactor this function to reduce its Cognitive Complexity from 18 to the 15 allowed.",
                        "CODE_SMELL", "CRITICAL", "20min", "web/app.js", 88, "javascript",
                        "brain-overload"},
                {"python:S5713", "Function \"handle\" has a cognitive complexity of 20 which is greater than 15 authorized.",
                        "CODE_SMELL", "MAJOR", "15min", "scripts/worker.py", 33, "python",
                        "brain-overload"},
                {"java:S1135", "Complete the task associated to this TODO comment.",
                        "CODE_SMELL", "INFO", "0min", "src/main/java/com/acme/Todo.java", 7, "java",
                        "cwe"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        int n = Math.min(limit, seeds.length);
        for (int i = 0; i < n; i++) {
            Object[] s = seeds[i];
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("projectKey", projectKey);
            row.put("issueKey", projectKey + "-" + (1000 + i));
            row.put("ruleKey", s[0]);
            row.put("message", s[1]);
            row.put("issueType", s[2]);
            row.put("severity", s[3]);
            row.put("status", "OPEN");
            row.put("effort", s[4]);
            row.put("debt", s[4]);
            row.put("filePath", s[5]);
            row.put("lineNumber", s[6]);
            row.put("language", s[7]);
            row.put("componentKey", projectKey + ":" + s[5]);
            row.put("tags", String.valueOf(s[8]).split(","));
            row.put("fingerprint", "seed|" + projectKey + "|" + s[0] + "|" + s[5] + "|" + s[6]);
            out.add(row);
        }
        return out;
    }

    private List<Map<String, Object>> fetchSonarIssues(String baseUrl, String token,
                                                       String projectKey, int limit) throws Exception {
        String url = baseUrl.replaceAll("/$", "")
                + "/api/issues/search?componentKeys="
                + URLEncoder.encode(projectKey, StandardCharsets.UTF_8)
                + "&ps=" + Math.min(limit, 100)
                + "&resolved=false";
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(12))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) {
            String basic = java.util.Base64.getEncoder()
                    .encodeToString((token + ":").getBytes(StandardCharsets.UTF_8));
            req = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(12))
                    .header("Authorization", "Basic " + basic)
                    .GET()
                    .build();
            resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() >= 400) {
                throw new IllegalStateException("Sonar issues HTTP " + resp.statusCode());
            }
        }
        Map<String, Object> root = MAPPER.readValue(resp.body(), new TypeReference<>() {});
        Object issues = root.get("issues");
        List<Map<String, Object>> out = new ArrayList<>();
        if (issues instanceof List<?> list) {
            for (Object o : list) {
                if (o instanceof Map<?, ?> m) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> cast = (Map<String, Object>) m;
                    out.add(cast);
                }
            }
        }
        return out;
    }

    private Map<String, Object> normalizeSonar(String projectKey, Map<String, Object> h) {
        Map<String, Object> row = new LinkedHashMap<>();
        String key = str(h, "key");
        String rule = str(h, "rule");
        if (rule == null) rule = "sonar:unknown";
        String comp = str(h, "component");
        String path = null;
        if (comp != null && comp.contains(":")) {
            path = comp.substring(comp.indexOf(':') + 1);
        }
        Integer line = null;
        if (h.get("line") instanceof Number n) line = n.intValue();
        String status = str(h, "status");
        if (status == null) status = "OPEN";
        status = status.toUpperCase(Locale.ROOT);
        if (!STATUSES.contains(status)) status = "OPEN";
        row.put("projectKey", projectKey);
        row.put("issueKey", key);
        row.put("ruleKey", rule);
        row.put("message", str(h, "message") == null ? rule : str(h, "message"));
        row.put("issueType", normalizeType(str(h, "type")));
        row.put("severity", normalizeSeverity(str(h, "severity")));
        row.put("status", status);
        row.put("resolution", normalizeResolution(str(h, "resolution")));
        row.put("effort", str(h, "effort"));
        row.put("debt", str(h, "debt"));
        row.put("filePath", path);
        row.put("lineNumber", line);
        row.put("componentKey", comp);
        row.put("tags", h.get("tags"));
        row.put("fingerprint", "sonar|" + (key != null ? key : projectKey + "|" + rule + "|" + path + "|" + line));
        try {
            row.put("rawJson", MAPPER.writeValueAsString(h));
        } catch (Exception ignored) {
        }
        return row;
    }

    private SonarIssueEntity upsertFromNormalized(Map<String, Object> n, UUID tenantId) {
        String rawFp = str(n, "fingerprint");
        final String fp = (rawFp == null || rawFp.isBlank())
                ? "adhoc|" + str(n, "projectKey") + "|" + str(n, "ruleKey") + "|"
                + str(n, "filePath") + "|" + n.get("lineNumber")
                : rawFp;
        SonarIssueEntity e = issueRepository.findByTenantIdAndFingerprint(tenantId, fp)
                .or(() -> issueRepository.findByFingerprint(fp))
                .orElseGet(SonarIssueEntity::new);
        boolean create = e.getId() == null;
        if (create) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setFingerprint(fp);
        }
        e.setTenantId(tenantId);
        e.setProjectKey(str(n, "projectKey") == null ? "acme/demo" : str(n, "projectKey"));
        e.setIssueKey(str(n, "issueKey"));
        e.setRuleKey(str(n, "ruleKey") == null ? "unknown" : str(n, "ruleKey"));
        e.setMessage(str(n, "message"));
        e.setIssueType(normalizeType(str(n, "issueType")));
        e.setSeverity(normalizeSeverity(str(n, "severity")));
        String status = str(n, "status");
        e.setStatus(status != null && STATUSES.contains(status.toUpperCase(Locale.ROOT))
                ? status.toUpperCase(Locale.ROOT) : "OPEN");
        e.setResolution(normalizeResolution(str(n, "resolution")));
        e.setEffort(str(n, "effort"));
        e.setDebt(str(n, "debt"));
        e.setFilePath(str(n, "filePath"));
        if (n.get("lineNumber") instanceof Number num) e.setLineNumber(num.intValue());
        e.setLanguage(str(n, "language"));
        e.setComponentKey(str(n, "componentKey"));
        e.setTagsJson(writeTags(n.get("tags")));
        if (n.get("findingIds") instanceof List<?> ids) {
            List<String> parsed = new ArrayList<>();
            for (Object o : ids) if (o != null) parsed.add(String.valueOf(o));
            e.setFindingIdsJson(toJson(parsed));
        }
        if (n.get("scanJobId") != null) {
            try {
                e.setScanJobId(UUID.fromString(String.valueOf(n.get("scanJobId"))));
            } catch (Exception ignored) {
            }
        }
        e.setRawJson(str(n, "rawJson"));
        e.setLastSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return issueRepository.save(e);
    }

    private SonarIssueEntity require(UUID id) {
        return issueRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Sonar issue not found"));
    }

    private Map<String, Object> toView(SonarIssueEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("projectKey", e.getProjectKey());
        m.put("issueKey", e.getIssueKey());
        m.put("ruleKey", e.getRuleKey());
        m.put("message", e.getMessage());
        m.put("issueType", e.getIssueType());
        m.put("type", e.getIssueType());
        m.put("severity", e.getSeverity());
        m.put("status", e.getStatus());
        m.put("resolution", e.getResolution());
        m.put("effort", e.getEffort());
        m.put("debt", e.getDebt());
        m.put("filePath", e.getFilePath());
        m.put("lineNumber", e.getLineNumber());
        m.put("language", e.getLanguage());
        m.put("componentKey", e.getComponentKey());
        m.put("tags", parseIds(e.getTagsJson()));
        m.put("findingIds", parseIds(e.getFindingIdsJson()));
        m.put("scanJobId", e.getScanJobId() == null ? null : e.getScanJobId().toString());
        m.put("resolvedAt", e.getResolvedAt() == null ? null : e.getResolvedAt().toString());
        m.put("resolvedBy", e.getResolvedBy());
        m.put("resolveComment", e.getResolveComment());
        m.put("fingerprint", e.getFingerprint());
        m.put("lastSyncedAt", e.getLastSyncedAt() == null ? null : e.getLastSyncedAt().toString());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        return m;
    }

    private String writeTags(Object raw) {
        if (raw == null) return "[]";
        if (raw instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object o : list) if (o != null && !String.valueOf(o).isBlank()) out.add(String.valueOf(o));
            return toJson(out);
        }
        if (raw instanceof String[] arr) {
            return toJson(List.of(arr));
        }
        String s = String.valueOf(raw);
        if (s.startsWith("[")) return s;
        List<String> parts = new ArrayList<>();
        for (String p : s.split("[,\\s]+")) if (!p.isBlank()) parts.add(p.trim());
        return toJson(parts);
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
            return MAPPER.writeValueAsString(ids == null ? List.of() : ids);
        } catch (Exception e) {
            return "[]";
        }
    }

    private static String normalizeResolution(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String r = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_');
        if ("FALSEPOSITIVE".equals(r) || "FALSE_POSITIVE".equals(r)) return "FALSE_POSITIVE";
        if ("WONT_FIX".equals(r) || "WONTFIX".equals(r)) return "WONTFIX";
        if ("FIXED".equals(r) || "RESOLVED".equals(r)) return "FIXED";
        if ("REMOVED".equals(r)) return "REMOVED";
        return RESOLUTIONS.contains(r) ? r : null;
    }

    private static String normalizeType(String raw) {
        if (raw == null || raw.isBlank()) return "CODE_SMELL";
        String t = raw.trim().toUpperCase(Locale.ROOT).replace(' ', '_');
        if ("CODESMELL".equals(t)) return "CODE_SMELL";
        return TYPES.contains(t) ? t : "CODE_SMELL";
    }

    private static String normalizeSeverity(String raw) {
        if (raw == null || raw.isBlank()) return "MAJOR";
        String s = raw.trim().toUpperCase(Locale.ROOT);
        return SEVERITIES.contains(s) ? s : "MAJOR";
    }

    private static String str(Map<String, Object> m, String key) {
        if (m == null || m.get(key) == null) return null;
        String s = String.valueOf(m.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static String firstEnv(String... keys) {
        for (String k : keys) {
            String v = System.getenv(k);
            if (v != null && !v.isBlank()) return v.trim();
        }
        return null;
    }

    private record IssueHint(String ruleKey, String type, String severity, String effort, List<String> tags) {}
}
