package com.vulnscan.engine.fix;

import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 36 — Dependabot-style scheduled auto Fix-PR planning (dry-run by default).
 * Plans remediation PRs for recent completed CODE/SBOM scans linked to discovered repos.
 */
@Service
public class AutoRemediationService {

    private final ScanJobRepository scanJobRepository;
    private final RepositoryRepository repositoryRepository;
    private final FixPrService fixPrService;
    private final AuditService auditService;

    public AutoRemediationService(ScanJobRepository scanJobRepository,
                                  RepositoryRepository repositoryRepository,
                                  FixPrService fixPrService,
                                  AuditService auditService) {
        this.scanJobRepository = scanJobRepository;
        this.repositoryRepository = repositoryRepository;
        this.fixPrService = fixPrService;
        this.auditService = auditService;
    }

    public Map<String, Object> planAutoPrs(Map<String, Object> body, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String ecosystem = body == null || body.get("ecosystem") == null
                ? null : String.valueOf(body.get("ecosystem")).trim();
        String ownerRepo = body == null || body.get("ownerRepo") == null
                ? null : String.valueOf(body.get("ownerRepo")).trim();
        String baseBranch = body == null || body.get("baseBranch") == null
                ? "main" : String.valueOf(body.get("baseBranch"));
        int limit = 5;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 20));
        }

        List<ScanJobEntity> candidates = scanJobRepository.findByStatus(ScanStatus.COMPLETED).stream()
                .filter(j -> j.getTargetType() == ScanTargetType.CODE || j.getTargetType() == ScanTargetType.SBOM)
                .sorted((a, b) -> {
                    Instant aa = a.getFinishedAt() == null ? Instant.EPOCH : a.getFinishedAt();
                    Instant bb = b.getFinishedAt() == null ? Instant.EPOCH : b.getFinishedAt();
                    return bb.compareTo(aa);
                })
                .limit(50)
                .toList();

        List<Map<String, Object>> planned = new ArrayList<>();
        for (ScanJobEntity job : candidates) {
            if (planned.size() >= limit) break;
            String repo = ownerRepo;
            if (repo == null || repo.isBlank()) {
                repo = resolveOwnerRepo(job.getTarget());
            }
            if (repo == null || !repo.contains("/")) continue;
            if (ecosystem != null && !ecosystem.isBlank()) {
                // soft filter via options/engines text
                String engines = job.getEnginesUsed() == null ? "" : job.getEnginesUsed().toLowerCase(Locale.ROOT);
                if (!engines.contains(ecosystem.toLowerCase(Locale.ROOT))
                        && !String.valueOf(job.getTarget()).toLowerCase(Locale.ROOT).contains(ecosystem.toLowerCase(Locale.ROOT))) {
                    continue;
                }
            }
            try {
                Map<String, Object> opts = new LinkedHashMap<>();
                opts.put("dryRun", dryRun);
                if (!dryRun) {
                    opts.put("confirmAction", true);
                    opts.put("reason", "auto-remediation");
                }
                Map<String, Object> result = fixPrService.createFixPr(job.getId(), repo, baseBranch, opts);
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("scanId", job.getId().toString());
                row.put("ownerRepo", repo);
                row.put("dryRun", dryRun);
                row.put("result", result);
                planned.add(row);
            } catch (Exception e) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("scanId", job.getId().toString());
                row.put("ownerRepo", repo);
                row.put("error", e.getMessage());
                planned.add(row);
            }
        }

        auditService.record("AUTO_REMEDIATION_PLAN", actor, "Remediation", "auto-prs",
                "planned=" + planned.size() + " dryRun=" + dryRun, null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("planned", planned.size());
        out.put("items", planned);
        out.put("cue", "Dependabot-style auto Fix-PR plan — dryRun default; live needs confirm + GITHUB_TOKEN");
        return out;
    }

    private String resolveOwnerRepo(String target) {
        if (target == null) return null;
        // Prefer discovered repos whose localPath/cloneUrl matches
        for (RepositoryEntity r : repositoryRepository.findAll()) {
            String fullName = repoFullName(r);
            if (fullName != null && fullName.contains("/")) {
                if (target.contains(fullName)
                        || (r.getLocalPath() != null && target.startsWith(r.getLocalPath()))
                        || (r.getCloneUrl() != null && target.contains(r.getCloneUrl()))) {
                    return fullName;
                }
            }
        }
        // github.com/org/repo style
        return extractGithubOwnerRepo(target);
    }

    private static String repoFullName(RepositoryEntity r) {
        if (r.getName() != null && r.getName().contains("/")) return r.getName();
        String fromUrl = extractGithubOwnerRepo(r.getCloneUrl());
        if (fromUrl == null) fromUrl = extractGithubOwnerRepo(r.getHtmlUrl());
        return fromUrl != null ? fromUrl : r.getName();
    }

    private static String extractGithubOwnerRepo(String target) {
        if (target == null || target.isBlank()) return null;
        String t = target.replace('\\', '/');
        int idx = t.indexOf("github.com/");
        if (idx < 0) return null;
        String rest = t.substring(idx + "github.com/".length());
        String[] parts = rest.split("/");
        if (parts.length >= 2) return parts[0] + "/" + parts[1].replace(".git", "");
        return null;
    }
}
