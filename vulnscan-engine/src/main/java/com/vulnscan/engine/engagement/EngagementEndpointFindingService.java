package com.vulnscan.engine.engagement;

import com.vulnscan.core.entity.EngagementEndpointEntity;
import com.vulnscan.core.entity.EngagementEndpointFindingEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.EngagementEndpointFindingRepository;
import com.vulnscan.core.repository.EngagementEndpointRepository;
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
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 62 — DefectDojo Endpoint↔Finding binding (+ bind-from-scan, sync engagement list).
 */
@Service
public class EngagementEndpointFindingService {

    private final EngagementEndpointFindingRepository bindingRepository;
    private final EngagementEndpointRepository endpointRepository;
    private final RemediationCampaignRepository campaignRepository;
    private final FindingRepository findingRepository;
    private final EngagementService engagementService;
    private final AuditService auditService;

    public EngagementEndpointFindingService(EngagementEndpointFindingRepository bindingRepository,
                                            EngagementEndpointRepository endpointRepository,
                                            RemediationCampaignRepository campaignRepository,
                                            FindingRepository findingRepository,
                                            @Lazy EngagementService engagementService,
                                            AuditService auditService) {
        this.bindingRepository = bindingRepository;
        this.endpointRepository = endpointRepository;
        this.campaignRepository = campaignRepository;
        this.findingRepository = findingRepository;
        this.engagementService = engagementService;
        this.auditService = auditService;
    }

    public Map<String, Object> list(UUID engagementId, UUID endpointId, int limit) {
        EngagementEndpointEntity ep = requireEndpoint(engagementId, endpointId);
        int lim = Math.max(1, Math.min(limit <= 0 ? 100 : limit, 500));
        List<Map<String, Object>> findings = new ArrayList<>();
        for (EngagementEndpointFindingEntity b : bindingRepository.findByEndpointIdOrderByCreatedAtDesc(endpointId)) {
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
                row.put("location", f.getLocation());
                row.put("cveId", f.getCveId());
            }
            findings.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("engagementId", engagementId.toString());
        out.put("endpointId", endpointId.toString());
        out.put("endpoint", endpointLabel(ep));
        out.put("count", findings.size());
        out.put("totalBound", bindingRepository.countByEndpointId(endpointId));
        out.put("findings", findings);
        out.put("cue", "DefectDojo Endpoint findings — bound under engagement endpoint");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID engagementId, UUID endpointId, Map<String, Object> body, String actor) {
        requireEndpoint(engagementId, endpointId);
        List<String> ids = extractIds(body == null ? null : body.get("findingIds"));
        if (ids.isEmpty()) throw new IllegalArgumentException("findingIds required");
        int bound = bindIds(engagementId, endpointId, ids, actor);
        refreshCount(endpointId);
        Map<String, Object> out = list(engagementId, endpointId, 50);
        out.put("bound", bound);
        out.put("cue", "Findings bound to Endpoint and synced into engagement");
        return out;
    }

    /** Bind a single finding (used by derive). Returns true if newly bound. */
    @Transactional
    public boolean bindOne(UUID engagementId, UUID endpointId, UUID findingId, String actor) {
        if (findingRepository.findById(findingId).isEmpty()) return false;
        if (bindingRepository.findByEndpointIdAndFindingId(endpointId, findingId).isPresent()) return false;
        EngagementEndpointFindingEntity b = new EngagementEndpointFindingEntity();
        b.setId(UUID.randomUUID());
        b.setEngagementId(engagementId);
        b.setEndpointId(endpointId);
        b.setFindingId(findingId);
        b.setCreatedAt(Instant.now());
        b.setCreatedBy(actor);
        bindingRepository.save(b);
        engagementService.addFindings(engagementId, List.of(findingId.toString()), actor);
        refreshCount(endpointId);
        return true;
    }

    @Transactional
    public Map<String, Object> unbind(UUID engagementId, UUID endpointId, UUID findingId, String actor) {
        requireEndpoint(engagementId, endpointId);
        bindingRepository.deleteByEndpointIdAndFindingId(endpointId, findingId);
        refreshCount(endpointId);
        auditService.record("ENGAGEMENT_ENDPOINT_FINDING_UNBOUND", actor, "EngagementEndpoint",
                endpointId.toString(), findingId.toString(), null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("unbound", true);
        out.put("endpointId", endpointId.toString());
        out.put("findingId", findingId.toString());
        out.put("remaining", bindingRepository.countByEndpointId(endpointId));
        out.put("cue", "Finding unbound from Endpoint (engagement list unchanged)");
        return out;
    }

    @Transactional
    public Map<String, Object> bindFromScan(UUID engagementId, UUID endpointId,
                                            Map<String, Object> body, String actor) {
        EngagementEndpointEntity ep = requireEndpoint(engagementId, endpointId);
        if (body == null || body.get("scanId") == null || String.valueOf(body.get("scanId")).isBlank()) {
            throw new IllegalArgumentException("scanId is required");
        }
        UUID scanId = UUID.fromString(String.valueOf(body.get("scanId")));
        boolean dryRun = body.get("dryRun") != null && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int limit = 100;
        if (body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 500));
        }
        List<String> matched = new ArrayList<>();
        for (FindingEntity f : findingRepository.findByScanJobId(scanId)) {
            if (matched.size() >= limit) break;
            if (matchesEndpoint(ep, f.getLocation())) {
                matched.add(f.getId().toString());
            }
        }
        int bound = 0;
        if (!dryRun && !matched.isEmpty()) {
            bound = bindIds(engagementId, endpointId, matched, actor);
            refreshCount(endpointId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("engagementId", engagementId.toString());
        out.put("endpointId", endpointId.toString());
        out.put("endpoint", endpointLabel(ep));
        out.put("scanId", scanId.toString());
        out.put("matched", matched.size());
        out.put("bound", bound);
        out.put("dryRun", dryRun);
        out.put("findingIds", matched);
        out.put("cue", dryRun
                ? "Bind-from-scan dry-run — omit dryRun or set false to persist"
                : "Scan findings matching endpoint location bound");
        return out;
    }

    public long countForEndpoint(UUID endpointId) {
        return bindingRepository.countByEndpointId(endpointId);
    }

    public long countForEngagement(UUID engagementId) {
        return bindingRepository.countByEngagementId(engagementId);
    }

    public List<String> findingIdsForEndpoint(UUID endpointId, int limit) {
        int lim = Math.max(1, Math.min(limit <= 0 ? 20 : limit, 100));
        return bindingRepository.findByEndpointIdOrderByCreatedAtDesc(endpointId).stream()
                .limit(lim)
                .map(b -> b.getFindingId().toString())
                .toList();
    }

    private int bindIds(UUID engagementId, UUID endpointId, List<String> ids, String actor) {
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
            if (bindingRepository.findByEndpointIdAndFindingId(endpointId, fid).isPresent()) continue;
            EngagementEndpointFindingEntity b = new EngagementEndpointFindingEntity();
            b.setId(UUID.randomUUID());
            b.setEngagementId(engagementId);
            b.setEndpointId(endpointId);
            b.setFindingId(fid);
            b.setCreatedAt(Instant.now());
            b.setCreatedBy(actor);
            bindingRepository.save(b);
            bound++;
            boundIds.add(fid.toString());
        }
        if (!boundIds.isEmpty()) {
            engagementService.addFindings(engagementId, boundIds, actor);
            auditService.record("ENGAGEMENT_ENDPOINT_FINDINGS_BOUND", actor, "EngagementEndpoint",
                    endpointId.toString(), "bound=" + bound, null);
        }
        return bound;
    }

    private void refreshCount(UUID endpointId) {
        endpointRepository.findById(endpointId).ifPresent(ep -> {
            ep.setFindingsCount((int) bindingRepository.countByEndpointId(endpointId));
            endpointRepository.save(ep);
        });
    }

    private EngagementEndpointEntity requireEndpoint(UUID engagementId, UUID endpointId) {
        campaignRepository.findById(engagementId)
                .orElseThrow(() -> new IllegalArgumentException("Engagement not found"));
        EngagementEndpointEntity ep = endpointRepository.findById(endpointId)
                .orElseThrow(() -> new IllegalArgumentException("Endpoint not found"));
        if (!engagementId.equals(ep.getEngagementId())) {
            throw new IllegalArgumentException("Endpoint does not belong to engagement");
        }
        return ep;
    }

    static boolean matchesEndpoint(EngagementEndpointEntity ep, String location) {
        if (location == null || location.isBlank()) return false;
        String loc = location.toLowerCase(Locale.ROOT);
        String host = ep.getHost() == null ? "" : ep.getHost().toLowerCase(Locale.ROOT);
        String path = ep.getPath() == null ? "/" : ep.getPath().toLowerCase(Locale.ROOT);
        if (!host.isBlank() && !loc.contains(host)) return false;
        return path.equals("/") || loc.contains(path);
    }

    private static String endpointLabel(EngagementEndpointEntity ep) {
        String method = ep.getMethod() == null ? "GET" : ep.getMethod();
        String host = ep.getHost() == null ? "" : ep.getHost();
        String path = ep.getPath() == null ? "/" : ep.getPath();
        return method + " " + host + path;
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
