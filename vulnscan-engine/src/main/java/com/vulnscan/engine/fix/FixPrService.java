package com.vulnscan.engine.fix;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.cnapp.DetectRemediationService;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Creates a GitHub pull request with remediation guide and dependency manifest bumps when
 * a trusted fixed version is present on SCA findings.
 * Live writes require confirmAction + reason; dryRun (default) plans without GitHub mutations.
 * Wave 11: optional {@code campaignId} prefers campaign packages (DefectDojo engagement packaging).
 * Wave 60: registers Fix-PR lifecycle rows for status sync / close-on-merge.
 */
@Service
public class FixPrService {

    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final ManifestPatcher manifestPatcher;
    private final AiCodePatcher aiCodePatcher;
    private final DetectRemediationService detectRemediationService;
    private final FixPrLifecycleService fixPrLifecycleService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public FixPrService(FindingRepository findingRepository,
                        AuditService auditService,
                        ManifestPatcher manifestPatcher,
                        AiCodePatcher aiCodePatcher,
                        DetectRemediationService detectRemediationService,
                        @Lazy FixPrLifecycleService fixPrLifecycleService) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
        this.manifestPatcher = manifestPatcher;
        this.aiCodePatcher = aiCodePatcher;
        this.detectRemediationService = detectRemediationService;
        this.fixPrLifecycleService = fixPrLifecycleService;
    }

    public Map<String, Object> createFixPr(UUID scanId, String ownerRepo, String baseBranch) {
        return createFixPr(scanId, ownerRepo, baseBranch, Map.of("dryRun", true, "aiPatches", false));
    }

    public Map<String, Object> createFixPr(UUID scanId, String ownerRepo, String baseBranch, boolean aiPatches) {
        Map<String, Object> opts = new LinkedHashMap<>();
        opts.put("aiPatches", aiPatches);
        opts.put("dryRun", false);
        opts.put("confirmAction", true);
        opts.put("reason", "api-call");
        return createFixPr(scanId, ownerRepo, baseBranch, opts);
    }

    public Map<String, Object> createFixPr(UUID scanId, String ownerRepo, String baseBranch, Map<String, ?> opts) {
        Map<String, ?> body = opts == null ? Map.of() : opts;
        boolean dryRun = flag(body, "dryRun", true);
        boolean aiPatches = flag(body, "aiPatches", false);
        if (!dryRun) {
            requireLiveConfirm(body);
        }
        if (ownerRepo == null || !ownerRepo.contains("/")) {
            throw new IllegalArgumentException("ownerRepo must be like org/repo");
        }
        requireAllowedRepo(ownerRepo);

        Set<String> preferPackages = resolveCampaignPackages(body);
        List<FindingEntity> findings = selectFindings(findingRepository.findByScanJobId(scanId), preferPackages);
        if (findings.isEmpty()) {
            throw new IllegalArgumentException("No actionable findings for fix PR");
        }
        long reachableCount = findings.stream().filter(FixPrService::isReachable).count();
        long campaignPreferred = findings.stream().filter(f -> matchesPrefer(f, preferPackages)).count();
        String branch = "vulnscan/fix-" + scanId.toString().substring(0, 8);
        String base = baseBranch == null || baseBranch.isBlank() ? "main" : baseBranch;

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("scanId", scanId.toString());
        result.put("ownerRepo", ownerRepo);
        result.put("branch", branch);
        result.put("baseBranch", base);
        result.put("findingsIncluded", findings.size());
        result.put("reachableCount", reachableCount);
        result.put("campaignPreferredCount", campaignPreferred);
        result.put("campaignPackages", preferPackages);
        result.put("aiPatches", aiPatches);
        result.put("dryRun", dryRun);
        result.put("findingTitles", findings.stream().limit(20).map(FindingEntity::getTitle).toList());
        result.put("findingIds", findings.stream().map(f -> f.getId().toString()).toList());

        if (dryRun) {
            result.put("pullRequestUrl", null);
            result.put("message", "dryRun=true — no GitHub writes; set dryRun=false, confirmAction=true, reason");
            auditService.record("FIX_PR_DRY_RUN", "api", "ScanJob", scanId.toString(),
                    ownerRepo + "|" + findings.size() + "|reachable=" + reachableCount);
            fixPrLifecycleService.registerFromFixPr(result, null, "api");
            return result;
        }

        String token = System.getenv().getOrDefault("GITHUB_TOKEN", "");
        if (token.isBlank()) {
            throw new IllegalStateException("GITHUB_TOKEN is required to open fix PRs");
        }
        try {
            String sha = getRefSha(ownerRepo, base, token);
            createRef(ownerRepo, branch, sha, token);

            Map<String, String> manifests = loadManifests(ownerRepo, base, token);
            List<ManifestPatcher.Patch> patches = new ArrayList<>(manifestPatcher.buildPatches(findings, manifests));
            List<String> patchedPaths = new ArrayList<>();
            List<String> sourcePatched = new ArrayList<>();
            for (ManifestPatcher.Patch p : patches) {
                putFile(ownerRepo, branch, p.path(), p.content(), token,
                        "fix(deps): bump " + p.packageName() + " to " + p.toVersion());
                patchedPaths.add(p.path());
            }
            if (aiPatches) {
                Map<String, String> sources = aiCodePatcher.loadSourcesFromGithub(ownerRepo, base, token, findings);
                List<ManifestPatcher.Patch> ai = aiCodePatcher.buildPatches(findings, sources);
                for (ManifestPatcher.Patch p : ai) {
                    putFile(ownerRepo, branch, p.path(), p.content(), token,
                            "fix(security): semantic patch for " + p.packageName());
                    sourcePatched.add(p.path());
                    patches.add(p);
                }
            }

            String md = buildRemediationMarkdown(scanId, findings, patches);
            String path = "vulnscan/REMEDIATION-" + scanId.toString().substring(0, 8) + ".md";
            putFile(ownerRepo, branch, path, md, token, "docs(security): add VulnScan remediation guide");
            Map<String, Object> pr = openPr(ownerRepo, branch, base,
                    "fix(security): VulnScan remediation for scan " + scanId.toString().substring(0, 8),
                    md, token);
            String prUrl = String.valueOf(pr.getOrDefault("html_url", ""));
            auditService.record("FIX_PR_CREATED", "api", "ScanJob", scanId.toString(),
                    prUrl + "|" + reason(body));
            result.put("pullRequestUrl", prUrl);
            if (pr.get("number") != null) result.put("prNumber", pr.get("number"));
            result.put("remediationPath", path);
            result.put("manifestsPatched", patchedPaths);
            result.put("sourceFilesPatched", sourcePatched);
            result.put("reason", reason(body));
            fixPrLifecycleService.registerFromFixPr(result, null, "api");
            return result;
        } catch (IllegalStateException | IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Fix PR failed: " + e.getMessage(), e);
        }
    }

    static void requireLiveConfirm(Map<String, ?> body) {
        Object confirm = body.get("confirmAction");
        boolean ok = confirm instanceof Boolean b ? b
                : "true".equalsIgnoreCase(String.valueOf(confirm));
        if (!ok) {
            throw new IllegalArgumentException(
                    "Live fix PR requires confirmAction=true (and dryRun=false)");
        }
        if (reason(body).length() < 4) {
            throw new IllegalArgumentException("Live fix PR requires reason (min 4 chars) for audit");
        }
    }

    static String reason(Map<String, ?> body) {
        Object r = body.get("reason");
        return r == null ? "" : String.valueOf(r).trim();
    }

    static boolean flag(Map<String, ?> body, String key, boolean defaultValue) {
        if (body == null || !body.containsKey(key) || body.get(key) == null) return defaultValue;
        Object v = body.get(key);
        if (v instanceof Boolean b) return b;
        String s = String.valueOf(v).trim();
        if (s.isEmpty()) return defaultValue;
        return "true".equalsIgnoreCase(s) || "1".equals(s);
    }

    static void requireAllowedRepo(String ownerRepo) {
        String allow = System.getenv("VULNSCAN_FIX_PR_REPOS");
        if (allow == null || allow.isBlank()) return;
        Set<String> allowed = Arrays.stream(allow.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toSet());
        if (!allowed.contains(ownerRepo)) {
            throw new IllegalArgumentException(
                    "ownerRepo not in VULNSCAN_FIX_PR_REPOS allowlist: " + allowed);
        }
    }

    /** Prefer REACHABLE SCA/CVE, then CRITICAL/HIGH, then other actionable categories. */
    static List<FindingEntity> selectFindings(List<FindingEntity> all) {
        return selectFindings(all, Set.of());
    }

    /** Wave 11: prefer campaign packages / CVEs first (DefectDojo engagement packaging style). */
    public static List<FindingEntity> selectFindings(List<FindingEntity> all, Set<String> preferPackages) {
        if (all == null) return List.of();
        Set<String> prefer = preferPackages == null ? Set.of() : preferPackages;
        return all.stream()
                .filter(FixPrService::isActionable)
                .sorted(Comparator
                        .comparing((FindingEntity f) -> !matchesPrefer(f, prefer))
                        .thenComparing((FindingEntity f) -> !isReachable(f))
                        .thenComparing(f -> severityRank(f.getSeverity()))
                        .thenComparing(f -> f.getTitle() == null ? "" : f.getTitle()))
                .limit(50)
                .toList();
    }

    private Set<String> resolveCampaignPackages(Map<String, ?> body) {
        Set<String> out = new HashSet<>();
        if (body == null) return out;
        Object cid = body.get("campaignId");
        if (cid != null && !String.valueOf(cid).isBlank()) {
            try {
                out.addAll(detectRemediationService.campaignPreferredPackages(UUID.fromString(String.valueOf(cid))));
            } catch (Exception ignored) {
            }
        }
        if (body.get("preferPackages") instanceof List<?> list) {
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) {
                    out.add(String.valueOf(o).toLowerCase(Locale.ROOT));
                }
            }
        }
        return out;
    }

    static boolean matchesPrefer(FindingEntity f, Set<String> prefer) {
        if (prefer == null || prefer.isEmpty() || f == null) return false;
        if (f.getPackageName() != null && prefer.contains(f.getPackageName().toLowerCase(Locale.ROOT))) return true;
        return f.getCveId() != null && prefer.contains(f.getCveId().toLowerCase(Locale.ROOT));
    }

    static boolean isActionable(FindingEntity f) {
        if (f == null || f.getCategory() == null) return false;
        FindingCategory c = f.getCategory();
        if (c == FindingCategory.SECRET || c == FindingCategory.SCA || c == FindingCategory.SAST
                || c == FindingCategory.ZERO_TRUST || c == FindingCategory.CVE) {
            return true;
        }
        Severity s = f.getSeverity();
        return s == Severity.CRITICAL || s == Severity.HIGH;
    }

    static boolean isReachable(FindingEntity f) {
        String tags = f.getComplianceTags() == null ? "" : f.getComplianceTags().toUpperCase(Locale.ROOT);
        String sub = f.getSubCategory() == null ? "" : f.getSubCategory().toUpperCase(Locale.ROOT);
        return tags.contains("REACHABLE") || sub.contains("REACHABLE");
    }

    private static int severityRank(Severity s) {
        if (s == null) return 9;
        return switch (s) {
            case CRITICAL -> 0;
            case HIGH -> 1;
            case MEDIUM -> 2;
            case LOW -> 3;
            case INFO -> 4;
        };
    }

    private Map<String, String> loadManifests(String repo, String ref, String token) {
        Map<String, String> files = new LinkedHashMap<>();
        for (String path : List.of("pom.xml", "package.json", "requirements.txt", "go.mod",
                "backend/pom.xml", "frontend/package.json")) {
            try {
                String content = getFileContent(repo, path, ref, token);
                if (content != null) files.put(path, content);
            } catch (Exception ignored) {
            }
        }
        return files;
    }

    private String getFileContent(String repo, String path, String ref, String token) throws Exception {
        JsonMap resp = github("GET", "/repos/" + repo + "/contents/" + path + "?ref=" + ref, null, token);
        Object encoding = resp.get("encoding");
        Object content = resp.get("content");
        if (content == null) return null;
        String raw = String.valueOf(content).replace("\n", "");
        if ("base64".equals(String.valueOf(encoding))) {
            return new String(Base64.getDecoder().decode(raw), StandardCharsets.UTF_8);
        }
        return String.valueOf(content);
    }

    private String buildRemediationMarkdown(UUID scanId, List<FindingEntity> findings,
                                            List<ManifestPatcher.Patch> patches) {
        StringBuilder sb = new StringBuilder();
        sb.append("# VulnScan remediation guide\n\n");
        sb.append("Scan: `").append(scanId).append("`\n\n");
        if (!patches.isEmpty()) {
            sb.append("## Automatic dependency bumps\n\n");
            for (ManifestPatcher.Patch p : patches) {
                sb.append("- `").append(p.path()).append("`: `").append(p.packageName())
                        .append("` ").append(p.fromVersion() == null ? "?" : p.fromVersion())
                        .append(" → `").append(p.toVersion()).append("`\n");
            }
            sb.append("\n");
        }
        sb.append("Apply remaining remediations below, then re-scan.\n\n");
        for (FindingEntity f : findings) {
            sb.append("## ").append(f.getSeverity()).append(" — ").append(escape(f.getTitle())).append("\n\n");
            sb.append("- Category: `").append(f.getCategory()).append("`\n");
            if (isReachable(f)) sb.append("- Reachability: `REACHABLE` (import/usage evidence)\n");
            if (f.getLocation() != null) sb.append("- Location: `").append(escape(f.getLocation())).append("`\n");
            if (f.getCveId() != null) sb.append("- CVE: `").append(f.getCveId()).append("`\n");
            if (f.getPackageName() != null) {
                sb.append("- Package: `").append(f.getPackageName());
                if (f.getPackageVersion() != null) sb.append("@").append(f.getPackageVersion());
                sb.append("`\n");
            }
            if (f.getRemediation() != null) {
                sb.append("\n**Remediation:** ").append(escape(f.getRemediation())).append("\n\n");
            }
            sb.append("---\n\n");
        }
        return sb.toString();
    }

    private String getRefSha(String repo, String branch, String token) throws Exception {
        JsonMap resp = github("GET", "/repos/" + repo + "/git/ref/heads/" + branch, null, token);
        return String.valueOf(((Map<?, ?>) resp.get("object")).get("sha"));
    }

    private void createRef(String repo, String branch, String sha, String token) throws Exception {
        github("POST", "/repos/" + repo + "/git/refs",
                Map.of("ref", "refs/heads/" + branch, "sha", sha), token);
    }

    private void putFile(String repo, String branch, String path, String content, String token, String message) throws Exception {
        String b64 = Base64.getEncoder().encodeToString(content.getBytes(StandardCharsets.UTF_8));
        Map<String, Object> body = new HashMap<>();
        body.put("message", message);
        body.put("content", b64);
        body.put("branch", branch);
        try {
            JsonMap existing = github("GET", "/repos/" + repo + "/contents/" + path + "?ref=" + branch, null, token);
            if (existing.get("sha") != null) {
                body.put("sha", String.valueOf(existing.get("sha")));
            }
        } catch (Exception ignored) {
        }
        github("PUT", "/repos/" + repo + "/contents/" + path, body, token);
    }

    private Map<String, Object> openPr(String repo, String head, String base, String title, String body, String token) throws Exception {
        JsonMap resp = github("POST", "/repos/" + repo + "/pulls",
                Map.of("title", title, "head", head, "base", base, "body", body), token);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("html_url", String.valueOf(resp.getOrDefault("html_url", "")));
        if (resp.get("number") != null) out.put("number", resp.get("number"));
        return out;
    }

    @SuppressWarnings("unchecked")
    private JsonMap github(String method, String path, Map<String, Object> body, String token) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder()
                .uri(URI.create("https://api.github.com" + path))
                .timeout(Duration.ofSeconds(30))
                .header("Accept", "application/vnd.github+json")
                .header("Authorization", "Bearer " + token)
                .header("User-Agent", "vulnscan");
        if (body != null) {
            b.method(method, HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body)));
            b.header("Content-Type", "application/json");
        } else {
            b.method(method, HttpRequest.BodyPublishers.noBody());
        }
        HttpResponse<String> resp = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) {
            throw new IllegalStateException("GitHub API " + resp.statusCode() + ": " + truncate(resp.body(), 300));
        }
        if (resp.body() == null || resp.body().isBlank()) return new JsonMap();
        return new JsonMap(mapper.readValue(resp.body(), Map.class));
    }

    private String escape(String s) {
        return s == null ? "" : s.replace("\n", " ");
    }

    private String truncate(String s, int n) {
        return s == null ? "" : (s.length() <= n ? s : s.substring(0, n) + "…");
    }

    private static final class JsonMap extends HashMap<String, Object> {
        JsonMap() {}
        JsonMap(Map<String, Object> m) { super(m); }
    }
}
