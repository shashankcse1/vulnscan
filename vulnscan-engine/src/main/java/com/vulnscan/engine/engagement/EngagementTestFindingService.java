package com.vulnscan.engine.engagement;

import com.vulnscan.core.entity.EngagementTestEntity;
import com.vulnscan.core.entity.EngagementTestFindingEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.repository.EngagementTestFindingRepository;
import com.vulnscan.core.repository.EngagementTestRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 61 — DefectDojo Test↔Finding binding (+ import from scan, sync engagement finding list).
 */
@Service
public class EngagementTestFindingService {

    private final EngagementTestFindingRepository bindingRepository;
    private final EngagementTestRepository testRepository;
    private final RemediationCampaignRepository campaignRepository;
    private final FindingRepository findingRepository;
    private final EngagementService engagementService;
    private final AuditService auditService;

    public EngagementTestFindingService(EngagementTestFindingRepository bindingRepository,
                                        EngagementTestRepository testRepository,
                                        RemediationCampaignRepository campaignRepository,
                                        FindingRepository findingRepository,
                                        @Lazy EngagementService engagementService,
                                        AuditService auditService) {
        this.bindingRepository = bindingRepository;
        this.testRepository = testRepository;
        this.campaignRepository = campaignRepository;
        this.findingRepository = findingRepository;
        this.engagementService = engagementService;
        this.auditService = auditService;
    }

    public Map<String, Object> list(UUID engagementId, UUID testId, int limit) {
        EngagementTestEntity test = requireTest(engagementId, testId);
        int lim = Math.max(1, Math.min(limit <= 0 ? 100 : limit, 500));
        List<Map<String, Object>> findings = new ArrayList<>();
        for (EngagementTestFindingEntity b : bindingRepository.findByTestIdOrderByCreatedAtDesc(testId)) {
            if (findings.size() >= lim) break;
            FindingEntity f = findingRepository.findById(b.getFindingId()).orElse(null);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("bindingId", b.getId().toString());
            row.put("findingId", b.getFindingId().toString());
            row.put("boundAt", b.getCreatedAt() == null ? null : b.getCreatedAt().toString());
            row.put("boundBy", b.getCreatedBy());
            if (f != null) {
                row.put("title", f.getTitle());
                row.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
                row.put("status", f.getStatus() == null ? null : f.getStatus().name());
                row.put("cveId", f.getCveId());
                row.put("package", f.getPackageName());
            }
            findings.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("engagementId", engagementId.toString());
        out.put("testId", testId.toString());
        out.put("testName", test.getName());
        out.put("count", findings.size());
        out.put("totalBound", bindingRepository.countByTestId(testId));
        out.put("findings", findings);
        out.put("cue", "DefectDojo Test findings — bound under engagement test");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID engagementId, UUID testId, Map<String, Object> body, String actor) {
        requireTest(engagementId, testId);
        List<String> ids = extractIds(body == null ? null : body.get("findingIds"));
        if (ids.isEmpty()) throw new IllegalArgumentException("findingIds required");
        int bound = 0;
        List<String> boundIds = new ArrayList<>();
        for (String raw : ids) {
            UUID fid;
            try {
                fid = UUID.fromString(raw);
            } catch (Exception e) {
                continue;
            }
            if (findingRepository.findById(fid).isEmpty()) continue;
            if (bindingRepository.findByTestIdAndFindingId(testId, fid).isPresent()) continue;
            EngagementTestFindingEntity b = new EngagementTestFindingEntity();
            b.setId(UUID.randomUUID());
            b.setEngagementId(engagementId);
            b.setTestId(testId);
            b.setFindingId(fid);
            b.setCreatedAt(Instant.now());
            b.setCreatedBy(actor);
            bindingRepository.save(b);
            bound++;
            boundIds.add(fid.toString());
        }
        if (!boundIds.isEmpty()) {
            engagementService.addFindings(engagementId, boundIds, actor);
        }
        auditService.record("ENGAGEMENT_TEST_FINDINGS_BOUND", actor, "EngagementTest", testId.toString(),
                "bound=" + bound, null);
        Map<String, Object> out = list(engagementId, testId, 50);
        out.put("bound", bound);
        out.put("cue", "Findings bound to Test and synced into engagement");
        return out;
    }

    @Transactional
    public Map<String, Object> unbind(UUID engagementId, UUID testId, UUID findingId, String actor) {
        requireTest(engagementId, testId);
        bindingRepository.deleteByTestIdAndFindingId(testId, findingId);
        auditService.record("ENGAGEMENT_TEST_FINDING_UNBOUND", actor, "EngagementTest", testId.toString(),
                findingId.toString(), null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("unbound", true);
        out.put("testId", testId.toString());
        out.put("findingId", findingId.toString());
        out.put("remaining", bindingRepository.countByTestId(testId));
        out.put("cue", "Finding unbound from Test (engagement list unchanged)");
        return out;
    }

    @Transactional
    public Map<String, Object> importFromScan(UUID engagementId, UUID testId, Map<String, Object> body, String actor) {
        EngagementTestEntity test = requireTest(engagementId, testId);
        UUID scanId = test.getScanId();
        if (body != null && body.get("scanId") != null && !String.valueOf(body.get("scanId")).isBlank()) {
            scanId = UUID.fromString(String.valueOf(body.get("scanId")));
            test.setScanId(scanId);
            testRepository.save(test);
        }
        if (scanId == null) {
            throw new IllegalArgumentException("Test has no scanId — pass scanId in body or create test with scanId");
        }
        int limit = 100;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 500));
        }
        List<String> ids = findingRepository.findByScanJobId(scanId).stream()
                .limit(limit)
                .map(f -> f.getId().toString())
                .toList();
        Map<String, Object> bindBody = Map.of("findingIds", ids);
        Map<String, Object> out = bind(engagementId, testId, bindBody, actor);
        out.put("scanId", scanId.toString());
        out.put("importedCandidates", ids.size());
        out.put("cue", "Imported scan findings into Test binding + engagement");
        return out;
    }

    public long countForTest(UUID testId) {
        return bindingRepository.countByTestId(testId);
    }

    public List<String> findingIdsForTest(UUID testId, int limit) {
        int lim = Math.max(1, Math.min(limit <= 0 ? 20 : limit, 100));
        return bindingRepository.findByTestIdOrderByCreatedAtDesc(testId).stream()
                .limit(lim)
                .map(b -> b.getFindingId().toString())
                .toList();
    }

    private EngagementTestEntity requireTest(UUID engagementId, UUID testId) {
        campaignRepository.findById(engagementId)
                .orElseThrow(() -> new IllegalArgumentException("Engagement not found"));
        EngagementTestEntity t = testRepository.findById(testId)
                .orElseThrow(() -> new IllegalArgumentException("Test not found"));
        if (!engagementId.equals(t.getEngagementId())) {
            throw new IllegalArgumentException("Test does not belong to engagement");
        }
        return t;
    }

    private static List<String> extractIds(Object raw) {
        List<String> out = new ArrayList<>();
        if (raw instanceof List<?> list) {
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) out.add(String.valueOf(o).trim());
            }
        }
        return out;
    }
}
