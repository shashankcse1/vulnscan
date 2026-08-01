package com.vulnscan.engine.ci;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SecurityHotspotEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.SecurityHotspotRepository;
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
 * Wave 72 — Sonar Security Hotspots inbox lite.
 * Mirrors SonarQube hotspots search / change_status (TO_REVIEW → REVIEWED + SAFE|FIXED|ACKNOWLEDGED).
 * Still not SonarQube Security Hotspots SaaS / SQALE product.
 */
@Service
public class SecurityHotspotService {

    private static final Set<String> STATUSES = Set.of("TO_REVIEW", "REVIEWED");
    private static final Set<String> RESOLUTIONS = Set.of("SAFE", "FIXED", "ACKNOWLEDGED");
    private static final Set<String> PROBABILITIES = Set.of("HIGH", "MEDIUM", "LOW");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final SecurityHotspotRepository hotspotRepository;
    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public SecurityHotspotService(SecurityHotspotRepository hotspotRepository,
                                  FindingRepository findingRepository,
                                  AuditService auditService) {
        this.hotspotRepository = hotspotRepository;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    public Map<String, Object> list(String status, String securityCategory, String probability,
                                    String projectKey, int limit) {
        int lim = Math.max(1, Math.min(limit <= 0 ? 50 : limit, 200));
        List<SecurityHotspotEntity> all = hotspotRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc();
        List<Map<String, Object>> items = new ArrayList<>();
        Map<String, Long> byStatus = new LinkedHashMap<>();
        Map<String, Long> byCategory = new LinkedHashMap<>();
        Map<String, Long> byProbability = new LinkedHashMap<>();
        for (SecurityHotspotEntity e : all) {
            byStatus.merge(e.getStatus() == null ? "UNKNOWN" : e.getStatus(), 1L, Long::sum);
            byCategory.merge(e.getSecurityCategory() == null ? "UNKNOWN" : e.getSecurityCategory(), 1L, Long::sum);
            byProbability.merge(e.getVulnerabilityProbability() == null ? "UNKNOWN"
                    : e.getVulnerabilityProbability(), 1L, Long::sum);
            if (status != null && !status.isBlank() && !status.equalsIgnoreCase(e.getStatus())) continue;
            if (securityCategory != null && !securityCategory.isBlank()
                    && (e.getSecurityCategory() == null
                    || !securityCategory.equalsIgnoreCase(e.getSecurityCategory()))) continue;
            if (probability != null && !probability.isBlank()
                    && (e.getVulnerabilityProbability() == null
                    || !probability.equalsIgnoreCase(e.getVulnerabilityProbability()))) continue;
            if (projectKey != null && !projectKey.isBlank()
                    && !projectKey.equalsIgnoreCase(e.getProjectKey())) continue;
            if (items.size() < lim) items.add(toView(e));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("total", all.size());
        out.put("byStatus", byStatus);
        out.put("byCategory", byCategory);
        out.put("byProbability", byProbability);
        out.put("items", items);
        out.put("statuses", STATUSES);
        out.put("resolutions", RESOLUTIONS);
        out.put("cue", "Sonar Security Hotspots inbox lite (Wave 72) — not SonarQube Hotspots SaaS");
        return out;
    }

    public Map<String, Object> get(UUID id) {
        SecurityHotspotEntity e = hotspotRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Security hotspot not found"));
        Map<String, Object> out = toView(e);
        out.put("cue", "Security hotspot detail");
        return out;
    }

    public Map<String, Object> summary() {
        Map<String, Object> listed = list(null, null, null, null, 20);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", listed.get("total"));
        out.put("byStatus", listed.get("byStatus"));
        out.put("byCategory", listed.get("byCategory"));
        out.put("byProbability", listed.get("byProbability"));
        out.put("toReview", hotspotRepository.countByStatus("TO_REVIEW"));
        out.put("reviewed", hotspotRepository.countByStatus("REVIEWED"));
        out.put("recent", listed.get("items"));
        out.put("cue", "Security Hotspots inbox summary");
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
            for (Map<String, Object> seed : seedHotspots(projectKey, limit)) {
                preview.add(seed);
                if (!dryRun) upserted.add(toView(upsertFromNormalized(seed, tenantId)));
            }
        } else if (sonarToken != null && !sonarToken.isBlank()) {
            mode = "sonar";
            try {
                List<Map<String, Object>> remote = fetchSonarHotspots(sonarUrl, sonarToken, projectKey, limit);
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
                for (Map<String, Object> seed : seedHotspots(projectKey, Math.min(limit, 4))) {
                    preview.add(seed);
                    if (!dryRun) upserted.add(toView(upsertFromNormalized(seed, tenantId)));
                }
            }
        } else if (fromFindings) {
            mode = "fromFindings";
            List<Map<String, Object>> derived = deriveFromFindings(projectKey, limit);
            if (derived.isEmpty()) {
                mode = "seed(no-findings)";
                derived = seedHotspots(projectKey, Math.min(limit, 4));
            }
            for (Map<String, Object> row : derived) {
                preview.add(row);
                if (!dryRun) upserted.add(toView(upsertFromNormalized(row, tenantId)));
            }
        } else {
            mode = "seed(default)";
            for (Map<String, Object> seed : seedHotspots(projectKey, Math.min(limit, 4))) {
                preview.add(seed);
                if (!dryRun) upserted.add(toView(upsertFromNormalized(seed, tenantId)));
            }
        }

        if (!dryRun && !upserted.isEmpty()) {
            auditService.record("SECURITY_HOTSPOTS_SYNCED", actor, "SecurityHotspot",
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
                : "Security Hotspots synced into inbox");
        return out;
    }

    @Transactional
    public Map<String, Object> review(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        SecurityHotspotEntity e = hotspotRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Security hotspot not found"));
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String resolution = body == null ? null : str(body, "resolution");
        if (resolution == null) resolution = body == null ? null : str(body, "status");
        resolution = normalizeResolution(resolution);
        if (resolution == null || !RESOLUTIONS.contains(resolution)) {
            throw new IllegalArgumentException("resolution required: SAFE | FIXED | ACKNOWLEDGED");
        }
        String comment = body == null ? null : str(body, "comment");
        if (comment == null) comment = body == null ? null : str(body, "reviewComment");
        if (comment != null && comment.length() > 480) comment = comment.substring(0, 480);

        if (!dryRun) {
            e.setStatus("REVIEWED");
            e.setResolution(resolution);
            e.setReviewComment(comment);
            e.setReviewedAt(Instant.now());
            e.setReviewedBy(actor);
            e.setUpdatedAt(Instant.now());
            hotspotRepository.save(e);
            auditService.record("SECURITY_HOTSPOT_REVIEWED", actor, "SecurityHotspot",
                    id.toString(), resolution, tenantId);
        }

        Map<String, Object> out = toView(e);
        out.put("dryRun", dryRun);
        out.put("wouldReview", dryRun);
        out.put("cue", dryRun
                ? "Review dry-run — omit dryRun or set false to persist"
                : "Hotspot reviewed as " + resolution);
        return out;
    }

    @Transactional
    public Map<String, Object> reopen(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        SecurityHotspotEntity e = hotspotRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Security hotspot not found"));
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        if (!dryRun) {
            e.setStatus("TO_REVIEW");
            e.setResolution(null);
            e.setReviewComment(null);
            e.setReviewedAt(null);
            e.setReviewedBy(null);
            e.setUpdatedAt(Instant.now());
            hotspotRepository.save(e);
            auditService.record("SECURITY_HOTSPOT_REOPENED", actor, "SecurityHotspot",
                    id.toString(), null, tenantId);
        }

        Map<String, Object> out = toView(e);
        out.put("dryRun", dryRun);
        out.put("wouldReopen", dryRun);
        out.put("cue", dryRun
                ? "Reopen dry-run — omit dryRun or set false to persist"
                : "Hotspot reopened to TO_REVIEW");
        return out;
    }

    @Transactional
    public Map<String, Object> linkFindings(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        SecurityHotspotEntity e = hotspotRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Security hotspot not found"));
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
            String cat = e.getSecurityCategory() == null ? "" : e.getSecurityCategory().toLowerCase(Locale.ROOT);
            for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
                if (matched.size() >= limit) break;
                boolean sast = f.getCategory() == FindingCategory.SAST
                        || f.getCategory() == FindingCategory.SECRET;
                String title = f.getTitle() == null ? "" : f.getTitle().toLowerCase(Locale.ROOT);
                String loc = f.getLocation() == null ? "" : f.getLocation().toLowerCase(Locale.ROOT);
                String sub = f.getSubCategory() == null ? "" : f.getSubCategory().toLowerCase(Locale.ROOT);
                boolean hit = false;
                if (!path.isBlank() && loc.contains(path.replace('\\', '/'))) hit = true;
                if (!rule.isBlank() && (title.contains(rule) || sub.contains(rule)
                        || rule.contains(sub) && !sub.isBlank())) hit = true;
                if (!msg.isBlank() && title.contains(msg.substring(0, Math.min(24, msg.length())))) hit = true;
                if (sast && !cat.isBlank() && (title.contains(cat.replace('-', ' '))
                        || title.contains(cat) || sub.contains(cat))) hit = true;
                if (sast && path.isBlank() && rule.isBlank() && matched.size() < 3) hit = true;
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
            hotspotRepository.save(e);
            auditService.record("SECURITY_HOTSPOT_LINKED", actor, "SecurityHotspot",
                    id.toString(), "linked=" + matched.size(), tenantId);
        }

        Map<String, Object> out = toView(e);
        out.put("dryRun", dryRun);
        out.put("matchedFindingIds", matched);
        out.put("matchedCount", matched.size());
        out.put("cue", dryRun
                ? "Link-findings dry-run — omit dryRun or set false to persist"
                : "Linked " + matched.size() + " finding(s)");
        return out;
    }

    private List<Map<String, Object>> deriveFromFindings(String projectKey, int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
            if (out.size() >= limit) break;
            if (f.getCategory() != FindingCategory.SAST && f.getCategory() != FindingCategory.SECRET) continue;
            HotspotHint hint = classifyFinding(f);
            if (hint == null) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("projectKey", projectKey);
            row.put("ruleKey", hint.ruleKey());
            row.put("message", f.getTitle() == null ? hint.ruleKey() : f.getTitle());
            row.put("status", "TO_REVIEW");
            row.put("vulnerabilityProbability", hint.probability());
            row.put("securityCategory", hint.category());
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
            row.put("fingerprint", "finding|" + (f.getFingerprint() != null ? f.getFingerprint() : f.getId()));
            row.put("findingIds", List.of(f.getId().toString()));
            if (f.getScanJob() != null) row.put("scanJobId", f.getScanJob().getId().toString());
            out.add(row);
        }
        return out;
    }

    private HotspotHint classifyFinding(FindingEntity f) {
        String title = (f.getTitle() == null ? "" : f.getTitle()).toLowerCase(Locale.ROOT);
        String sub = (f.getSubCategory() == null ? "" : f.getSubCategory()).toLowerCase(Locale.ROOT);
        String cwe = (f.getCweId() == null ? "" : f.getCweId()).toLowerCase(Locale.ROOT);
        String blob = title + " " + sub + " " + cwe;
        if (blob.contains("sql") || blob.contains("cwe-89")) {
            return new HotspotHint("java:S2077", "sql-injection", "HIGH");
        }
        if (blob.contains("xss") || blob.contains("cross-site") || blob.contains("cwe-79")) {
            return new HotspotHint("javascript:S5131", "xss", "HIGH");
        }
        if (blob.contains("password") || blob.contains("hardcoded") || blob.contains("cwe-798")
                || blob.contains("secret") || blob.contains("token")) {
            return new HotspotHint("java:S2068", "auth", "HIGH");
        }
        if (blob.contains("tls") || blob.contains("ssl") || blob.contains("crypto")
                || blob.contains("cipher") || blob.contains("cwe-295") || blob.contains("cwe-327")) {
            return new HotspotHint("java:S4423", "cryptography", "MEDIUM");
        }
        if (blob.contains("command") || blob.contains("exec") || blob.contains("cwe-78")
                || blob.contains("injection")) {
            return new HotspotHint("python:S2076", "command-injection", "HIGH");
        }
        if (blob.contains("eval") || blob.contains("cwe-95")) {
            return new HotspotHint("javascript:S1523", "others", "MEDIUM");
        }
        if (f.getCategory() == FindingCategory.SAST) {
            return new HotspotHint("builtin:sast-hotspot", "others", "MEDIUM");
        }
        return null;
    }

    private List<Map<String, Object>> seedHotspots(String projectKey, int limit) {
        Object[][] seeds = {
                {"java:S2068", "Make sure this password is not hard-coded.", "HIGH", "auth",
                        "src/main/java/com/acme/AuthConfig.java", 42, "java"},
                {"java:S2077", "Make sure that using a dynamically formatted SQL query is safe here.", "HIGH",
                        "sql-injection", "src/main/java/com/acme/UserDao.java", 88, "java"},
                {"javascript:S5131", "Make sure that using user-controlled data here is safe.", "HIGH", "xss",
                        "web/app.js", 120, "javascript"},
                {"java:S4423", "Change this code to use a stronger protocol.", "MEDIUM", "cryptography",
                        "src/main/java/com/acme/TlsClient.java", 31, "java"},
                {"python:S2076", "Make sure that executing this OS command is safe here.", "HIGH",
                        "command-injection", "scripts/deploy.py", 55, "python"},
                {"java:S4830", "Enable server certificate validation on this SSL/TLS connection.", "MEDIUM",
                        "insecure-conf", "src/main/java/com/acme/HttpClientFactory.java", 19, "java"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        int n = Math.min(limit, seeds.length);
        for (int i = 0; i < n; i++) {
            Object[] s = seeds[i];
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("projectKey", projectKey);
            row.put("ruleKey", s[0]);
            row.put("message", s[1]);
            row.put("status", "TO_REVIEW");
            row.put("vulnerabilityProbability", s[2]);
            row.put("securityCategory", s[3]);
            row.put("filePath", s[4]);
            row.put("lineNumber", s[5]);
            row.put("language", s[6]);
            row.put("componentKey", projectKey + ":" + s[4]);
            row.put("fingerprint", "seed|" + projectKey + "|" + s[0] + "|" + s[4] + "|" + s[5]);
            out.add(row);
        }
        return out;
    }

    private List<Map<String, Object>> fetchSonarHotspots(String baseUrl, String token,
                                                         String projectKey, int limit) throws Exception {
        String url = baseUrl.replaceAll("/$", "")
                + "/api/hotspots/search?projectKey="
                + URLEncoder.encode(projectKey, StandardCharsets.UTF_8)
                + "&ps=" + Math.min(limit, 100);
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(12))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) {
            // try basic auth style (token as username)
            String basic = java.util.Base64.getEncoder()
                    .encodeToString((token + ":").getBytes(StandardCharsets.UTF_8));
            req = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(12))
                    .header("Authorization", "Basic " + basic)
                    .GET()
                    .build();
            resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() >= 400) {
                throw new IllegalStateException("Sonar hotspots HTTP " + resp.statusCode());
            }
        }
        Map<String, Object> root = MAPPER.readValue(resp.body(), new TypeReference<>() {});
        Object hotspots = root.get("hotspots");
        List<Map<String, Object>> out = new ArrayList<>();
        if (hotspots instanceof List<?> list) {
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
        String rule = str(h, "ruleKey");
        if (rule == null) rule = "sonar:unknown";
        String comp = str(h, "component");
        String path = str(h, "filePath");
        if (path == null && comp != null && comp.contains(":")) {
            path = comp.substring(comp.indexOf(':') + 1);
        }
        Integer line = null;
        if (h.get("line") instanceof Number n) line = n.intValue();
        String status = str(h, "status");
        if (status == null) status = "TO_REVIEW";
        status = status.toUpperCase(Locale.ROOT);
        if (!STATUSES.contains(status)) status = "TO_REVIEW";
        String resolution = normalizeResolution(str(h, "resolution"));
        row.put("projectKey", projectKey);
        row.put("ruleKey", rule);
        row.put("message", str(h, "message") == null ? rule : str(h, "message"));
        row.put("status", status);
        row.put("resolution", resolution);
        row.put("vulnerabilityProbability", normalizeProbability(str(h, "vulnerabilityProbability")));
        row.put("securityCategory", str(h, "securityCategory") == null ? "others" : str(h, "securityCategory"));
        row.put("filePath", path);
        row.put("lineNumber", line);
        row.put("componentKey", comp);
        row.put("fingerprint", "sonar|" + (key != null ? key : projectKey + "|" + rule + "|" + path + "|" + line));
        try {
            row.put("rawJson", MAPPER.writeValueAsString(h));
        } catch (Exception ignored) {
        }
        return row;
    }

    private SecurityHotspotEntity upsertFromNormalized(Map<String, Object> n, UUID tenantId) {
        String rawFp = str(n, "fingerprint");
        final String fp = (rawFp == null || rawFp.isBlank())
                ? "adhoc|" + str(n, "projectKey") + "|" + str(n, "ruleKey") + "|"
                + str(n, "filePath") + "|" + n.get("lineNumber")
                : rawFp;
        SecurityHotspotEntity e = hotspotRepository.findByTenantIdAndFingerprint(tenantId, fp)
                .or(() -> hotspotRepository.findByFingerprint(fp))
                .orElseGet(SecurityHotspotEntity::new);
        boolean create = e.getId() == null;
        if (create) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setFingerprint(fp);
        }
        e.setTenantId(tenantId);
        e.setProjectKey(str(n, "projectKey") == null ? "acme/demo" : str(n, "projectKey"));
        e.setRuleKey(str(n, "ruleKey") == null ? "unknown" : str(n, "ruleKey"));
        e.setMessage(str(n, "message"));
        String status = str(n, "status");
        e.setStatus(status != null && STATUSES.contains(status.toUpperCase(Locale.ROOT))
                ? status.toUpperCase(Locale.ROOT) : "TO_REVIEW");
        e.setResolution(normalizeResolution(str(n, "resolution")));
        e.setVulnerabilityProbability(normalizeProbability(str(n, "vulnerabilityProbability")));
        e.setSecurityCategory(str(n, "securityCategory"));
        e.setFilePath(str(n, "filePath"));
        if (n.get("lineNumber") instanceof Number num) e.setLineNumber(num.intValue());
        e.setLanguage(str(n, "language"));
        e.setComponentKey(str(n, "componentKey"));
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
        return hotspotRepository.save(e);
    }

    private Map<String, Object> toView(SecurityHotspotEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("projectKey", e.getProjectKey());
        m.put("ruleKey", e.getRuleKey());
        m.put("message", e.getMessage());
        m.put("status", e.getStatus());
        m.put("resolution", e.getResolution());
        m.put("vulnerabilityProbability", e.getVulnerabilityProbability());
        m.put("securityCategory", e.getSecurityCategory());
        m.put("filePath", e.getFilePath());
        m.put("lineNumber", e.getLineNumber());
        m.put("language", e.getLanguage());
        m.put("componentKey", e.getComponentKey());
        m.put("findingIds", parseIds(e.getFindingIdsJson()));
        m.put("scanJobId", e.getScanJobId() == null ? null : e.getScanJobId().toString());
        m.put("reviewedAt", e.getReviewedAt() == null ? null : e.getReviewedAt().toString());
        m.put("reviewedBy", e.getReviewedBy());
        m.put("reviewComment", e.getReviewComment());
        m.put("fingerprint", e.getFingerprint());
        m.put("lastSyncedAt", e.getLastSyncedAt() == null ? null : e.getLastSyncedAt().toString());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        return m;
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
        String r = raw.trim().toUpperCase(Locale.ROOT);
        if ("SAFE".equals(r) || "FALSE_POSITIVE".equals(r) || "WONT_FIX".equals(r)) return "SAFE";
        if ("FIXED".equals(r) || "RESOLVED".equals(r)) return "FIXED";
        if ("ACKNOWLEDGED".equals(r) || "ACCEPT".equals(r) || "ACCEPTED".equals(r)) return "ACKNOWLEDGED";
        return RESOLUTIONS.contains(r) ? r : null;
    }

    private static String normalizeProbability(String raw) {
        if (raw == null || raw.isBlank()) return "MEDIUM";
        String p = raw.trim().toUpperCase(Locale.ROOT);
        return PROBABILITIES.contains(p) ? p : "MEDIUM";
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

    private record HotspotHint(String ruleKey, String category, String probability) {}
}
