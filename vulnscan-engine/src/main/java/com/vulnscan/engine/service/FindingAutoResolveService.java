package com.vulnscan.engine.service;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 343 — Auto-resolve fixed findings on reimport (SecObserve/DefectDojo parity deepen).
 * Fingerprint identity across scans; mark absent OPEN as FIXED; reopen FIXED that return.
 */
@Service
public class FindingAutoResolveService {

    public static final String CUE =
            "Auto-resolve on reimport lite — fingerprint FIXED/reopen; not full DefectDojo engagement engine";

    private final FindingRepository findingRepository;
    private final ScanJobRepository scanJobRepository;
    private final ReimportMergeService reimportMergeService;
    private final AuditService auditService;

    public FindingAutoResolveService(FindingRepository findingRepository,
                                     ScanJobRepository scanJobRepository,
                                     ReimportMergeService reimportMergeService,
                                     AuditService auditService) {
        this.findingRepository = findingRepository;
        this.scanJobRepository = scanJobRepository;
        this.reimportMergeService = reimportMergeService;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> autoResolve(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        UUID currentScanId = parseUuid(body == null ? null : body.get("currentScanId"));
        UUID againstScanId = parseUuid(body == null ? null : body.get("againstScanId"));
        UUID repositoryId = parseUuid(body == null ? null : body.get("repositoryId"));

        if (currentScanId == null && repositoryId != null) {
            currentScanId = latestScanForRepo(repositoryId, tenantId, null);
        }
        if (currentScanId == null) {
            throw new IllegalArgumentException("currentScanId or repositoryId is required");
        }
        if (againstScanId == null) {
            ScanJobEntity cur = scanJobRepository.findById(currentScanId)
                    .orElseThrow(() -> new IllegalArgumentException("Current scan not found"));
            UUID repo = repositoryId != null ? repositoryId : extractRepo(cur);
            againstScanId = latestScanForRepo(repo, tenantId, currentScanId);
        }
        if (againstScanId == null) {
            Map<String, Object> empty = new LinkedHashMap<>();
            empty.put("dryRun", dryRun);
            empty.put("currentScanId", currentScanId.toString());
            empty.put("againstScanId", null);
            empty.put("fixed", 0);
            empty.put("reopened", 0);
            empty.put("cue", "No prior scan to compare — import a baseline scan first");
            empty.put("wave", 343);
            return empty;
        }

        if (dryRun) {
            return preview(currentScanId, againstScanId);
        }

        Map<String, Object> merge = reimportMergeService.merge(currentScanId, againstScanId, actor);
        int reopened = reopenReturnedFixed(currentScanId, againstScanId, actor);

        Map<String, Object> out = new LinkedHashMap<>(merge);
        out.put("dryRun", false);
        out.put("reopened", reopened);
        out.put("wave", 343);
        out.put("cue", CUE);
        auditService.record("FINDING_AUTO_RESOLVE", actor, "FindingAutoResolve", currentScanId.toString(),
                "fixed=" + merge.get("fixed") + " reopened=" + reopened, tenantId);
        return out;
    }

    private Map<String, Object> preview(UUID currentScanId, UUID againstScanId) {
        Map<String, FindingEntity> curr = index(findingRepository.findByScanJobId(currentScanId));
        Map<String, FindingEntity> prev = index(findingRepository.findByScanJobId(againstScanId));
        int wouldFix = 0;
        int wouldReopen = 0;
        for (Map.Entry<String, FindingEntity> e : prev.entrySet()) {
            if (curr.containsKey(e.getKey())) continue;
            if (e.getValue().getStatus() == FindingStatus.OPEN) wouldFix++;
        }
        for (Map.Entry<String, FindingEntity> e : curr.entrySet()) {
            FindingEntity p = prev.get(e.getKey());
            if (p != null && p.getStatus() == FindingStatus.FIXED
                    && e.getValue().getStatus() == FindingStatus.OPEN) {
                wouldReopen++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", true);
        out.put("currentScanId", currentScanId.toString());
        out.put("againstScanId", againstScanId.toString());
        out.put("wouldFix", wouldFix);
        out.put("wouldReopen", wouldReopen);
        out.put("wave", 343);
        out.put("cue", CUE);
        return out;
    }

    private int reopenReturnedFixed(UUID currentScanId, UUID againstScanId, String actor) {
        Map<String, FindingEntity> curr = index(findingRepository.findByScanJobId(currentScanId));
        Map<String, FindingEntity> prev = index(findingRepository.findByScanJobId(againstScanId));
        Instant now = Instant.now();
        int n = 0;
        for (Map.Entry<String, FindingEntity> e : curr.entrySet()) {
            FindingEntity p = prev.get(e.getKey());
            FindingEntity c = e.getValue();
            if (p == null || p.getStatus() != FindingStatus.FIXED) continue;
            if (c.getStatus() == FindingStatus.ACCEPTED || c.getStatus() == FindingStatus.FALSE_POSITIVE) continue;
            if (c.getStatus() != FindingStatus.OPEN) {
                c.setStatus(FindingStatus.OPEN);
            }
            c.setLastSeen(now);
            findingRepository.save(c);
            n++;
        }
        if (n > 0) {
            auditService.record("FINDING_REOPEN_ON_REIMPORT", actor, "FindingAutoResolve",
                    currentScanId.toString(), "reopened=" + n);
        }
        return n;
    }

    private UUID latestScanForRepo(UUID repositoryId, UUID tenantId, UUID exclude) {
        if (repositoryId == null) return null;
        List<ScanJobEntity> all = tenantId == null
                ? scanJobRepository.findAll()
                : scanJobRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        return all.stream()
                .filter(s -> exclude == null || !exclude.equals(s.getId()))
                .filter(s -> repositoryId.equals(extractRepo(s)))
                .sorted(Comparator.comparing(ScanJobEntity::getCreatedAt,
                        Comparator.nullsLast(Comparator.reverseOrder())))
                .map(ScanJobEntity::getId)
                .findFirst()
                .orElse(null);
    }

    private static UUID extractRepo(ScanJobEntity s) {
        // Prefer findings' repositoryId; fall back to target if UUID-shaped later
        return s.getRepositoryId();
    }

    private static Map<String, FindingEntity> index(List<FindingEntity> findings) {
        Map<String, FindingEntity> map = new HashMap<>();
        for (FindingEntity f : findings) {
            String fp = f.getFingerprint();
            if (fp == null || fp.isBlank()) continue;
            String title = f.getTitle() == null ? "" : f.getTitle().toLowerCase(Locale.ROOT);
            if (title.startsWith("imported ") && title.contains(" findings from ")) continue;
            map.putIfAbsent(fp, f);
        }
        return map;
    }

    private static UUID parseUuid(Object o) {
        if (o == null) return null;
        String s = String.valueOf(o).trim();
        if (s.isEmpty() || "null".equalsIgnoreCase(s)) return null;
        try {
            return UUID.fromString(s);
        } catch (Exception e) {
            return null;
        }
    }
}
