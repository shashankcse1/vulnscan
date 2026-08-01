package com.vulnscan.engine.engagement;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.entity.EngagementEndpointEntity;
import com.vulnscan.core.entity.EngagementTestEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.EngagementEndpointRepository;
import com.vulnscan.core.repository.EngagementTestRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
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
 * Wave 31 — DefectDojo Test / Endpoint lite nested under engagements (campaigns).
 * Wave 61 — tree enriched with Test finding counts.
 * Wave 62 — Endpoint↔Finding bindings + derive binds by location.
 */
@Service
public class EngagementTreeService {

    private final RemediationCampaignRepository campaignRepository;
    private final EngagementTestRepository testRepository;
    private final EngagementEndpointRepository endpointRepository;
    private final ScanJobRepository scanJobRepository;
    private final FindingRepository findingRepository;
    private final EngagementTestFindingService testFindingService;
    private final EngagementEndpointFindingService endpointFindingService;
    private final AuditService auditService;

    public EngagementTreeService(RemediationCampaignRepository campaignRepository,
                                 EngagementTestRepository testRepository,
                                 EngagementEndpointRepository endpointRepository,
                                 ScanJobRepository scanJobRepository,
                                 FindingRepository findingRepository,
                                 @Lazy EngagementTestFindingService testFindingService,
                                 @Lazy EngagementEndpointFindingService endpointFindingService,
                                 AuditService auditService) {
        this.campaignRepository = campaignRepository;
        this.testRepository = testRepository;
        this.endpointRepository = endpointRepository;
        this.scanJobRepository = scanJobRepository;
        this.findingRepository = findingRepository;
        this.testFindingService = testFindingService;
        this.endpointFindingService = endpointFindingService;
        this.auditService = auditService;
    }

    public List<Map<String, Object>> listTests(UUID engagementId) {
        requireEngagement(engagementId);
        return testRepository.findByEngagementIdOrderByCreatedAtDesc(engagementId).stream()
                .map(this::testView).toList();
    }

    public List<Map<String, Object>> listEndpoints(UUID engagementId) {
        requireEngagement(engagementId);
        return endpointRepository.findByEngagementIdOrderByCreatedAtDesc(engagementId).stream()
                .map(this::endpointView).toList();
    }

    public Map<String, Object> tree(UUID engagementId) {
        RemediationCampaignEntity e = requireEngagement(engagementId);
        List<Map<String, Object>> tests = listTests(engagementId);
        List<Map<String, Object>> endpoints = listEndpoints(engagementId);
        long testBound = tests.stream()
                .mapToLong(t -> t.get("findingCount") instanceof Number n ? n.longValue() : 0L)
                .sum();
        long endpointBound = endpoints.stream()
                .mapToLong(ep -> ep.get("findingCount") instanceof Number n ? n.longValue() : 0L)
                .sum();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("engagementId", e.getId().toString());
        out.put("title", e.getTitle());
        out.put("tests", tests);
        out.put("endpoints", endpoints);
        out.put("testFindingBindings", testBound);
        out.put("endpointFindingBindings", endpointBound);
        out.put("cue", "DefectDojo Test/Endpoint lite — findingCount on tests + endpoints (Wave 62)");
        return out;
    }

    @Transactional
    public Map<String, Object> addTest(UUID engagementId, Map<String, Object> body, String actor) {
        RemediationCampaignEntity e = requireEngagement(engagementId);
        UUID scanId = parseUuid(body == null ? null : body.get("scanId"));
        String name = body == null || body.get("name") == null ? null : String.valueOf(body.get("name")).trim();
        String testType = body == null || body.get("testType") == null ? null : String.valueOf(body.get("testType"));
        String tool = body == null || body.get("tool") == null ? null : String.valueOf(body.get("tool"));
        if (scanId != null) {
            ScanJobEntity job = scanJobRepository.findById(scanId)
                    .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
            if (name == null || name.isBlank()) {
                name = job.getTargetType() + " @" + job.getTarget();
            }
            if (testType == null || testType.isBlank()) {
                testType = job.getTargetType() == null ? "IMPORT" : job.getTargetType().name();
            }
            if (tool == null || tool.isBlank()) {
                tool = job.getEnginesUsed();
            }
        }
        if (name == null || name.isBlank()) {
            name = "Test " + Instant.now();
        }
        EngagementTestEntity t = new EngagementTestEntity();
        t.setId(UUID.randomUUID());
        t.setEngagementId(engagementId);
        t.setScanId(scanId);
        t.setName(name);
        t.setTestType(testType);
        t.setTool(tool);
        t.setCreatedAt(Instant.now());
        testRepository.save(t);
        auditService.record("ENGAGEMENT_TEST_ADDED", actor, "Engagement", engagementId.toString(),
                t.getName(), e.getTenantId());
        Map<String, Object> out = testView(t);
        out.put("cue", "DefectDojo Test lite attached to engagement");
        return out;
    }

    @Transactional
    public Map<String, Object> addEndpoint(UUID engagementId, Map<String, Object> body, String actor) {
        RemediationCampaignEntity e = requireEngagement(engagementId);
        EngagementEndpointEntity ep = new EngagementEndpointEntity();
        ep.setId(UUID.randomUUID());
        ep.setEngagementId(engagementId);
        ep.setHost(body == null || body.get("host") == null ? null : String.valueOf(body.get("host")));
        ep.setPath(body == null || body.get("path") == null ? "/" : String.valueOf(body.get("path")));
        ep.setMethod(body == null || body.get("method") == null ? "GET" : String.valueOf(body.get("method")));
        ep.setFindingsCount(body != null && body.get("findingsCount") instanceof Number n
                ? n.intValue() : 0);
        ep.setCreatedAt(Instant.now());
        endpointRepository.save(ep);
        auditService.record("ENGAGEMENT_ENDPOINT_ADDED", actor, "Engagement", engagementId.toString(),
                ep.getHost() + ep.getPath(), e.getTenantId());
        Map<String, Object> out = endpointView(ep);
        out.put("cue", "DefectDojo Endpoint lite");
        return out;
    }

    /**
     * Derive endpoints from WEB_APP / API / ZERO_TRUST finding locations linked to the engagement
     * (or from an optional scanId). Wave 62 also binds matching findings to each endpoint.
     */
    @Transactional
    public Map<String, Object> deriveEndpoints(UUID engagementId, Map<String, Object> body, String actor) {
        RemediationCampaignEntity e = requireEngagement(engagementId);
        UUID scanId = parseUuid(body == null ? null : body.get("scanId"));
        List<FindingEntity> findings = new ArrayList<>();
        if (scanId != null) {
            findings.addAll(findingRepository.findByScanJobId(scanId));
        } else if (e.getFindingIdsJson() != null && !e.getFindingIdsJson().isBlank()) {
            for (String id : e.getFindingIdsJson().replace("[", "").replace("]", "").replace("\"", "").split(",")) {
                String trimmed = id.trim();
                if (trimmed.isBlank()) continue;
                try {
                    findingRepository.findById(UUID.fromString(trimmed)).ifPresent(findings::add);
                } catch (IllegalArgumentException ignored) {
                }
            }
        }

        Map<String, EngagementEndpointEntity> existing = new LinkedHashMap<>();
        for (EngagementEndpointEntity ep : endpointRepository.findByEngagementIdOrderByCreatedAtDesc(engagementId)) {
            String key = endpointKey(ep.getMethod(), ep.getHost(), ep.getPath());
            existing.putIfAbsent(key, ep);
        }

        Map<String, List<FindingEntity>> byKey = new LinkedHashMap<>();
        for (FindingEntity f : findings) {
            if (!isWebLike(f)) continue;
            ParsedEndpoint pe = parseLocation(f.getLocation());
            if (pe == null) continue;
            String key = endpointKey(pe.method, pe.host, pe.path);
            byKey.computeIfAbsent(key, k -> new ArrayList<>()).add(f);
        }

        int created = 0;
        int bound = 0;
        Set<String> processed = new LinkedHashSet<>();
        for (Map.Entry<String, List<FindingEntity>> entry : byKey.entrySet()) {
            if (processed.size() >= 100) break;
            String key = entry.getKey();
            processed.add(key);
            EngagementEndpointEntity ep = existing.get(key);
            if (ep == null) {
                ParsedEndpoint pe = parseLocation(entry.getValue().get(0).getLocation());
                if (pe == null) continue;
                ep = new EngagementEndpointEntity();
                ep.setId(UUID.randomUUID());
                ep.setEngagementId(engagementId);
                ep.setHost(pe.host);
                ep.setPath(pe.path);
                ep.setMethod(pe.method);
                ep.setFindingsCount(0);
                ep.setCreatedAt(Instant.now());
                endpointRepository.save(ep);
                existing.put(key, ep);
                created++;
            }
            for (FindingEntity f : entry.getValue()) {
                if (endpointFindingService.bindOne(engagementId, ep.getId(), f.getId(), actor)) {
                    bound++;
                }
            }
        }
        auditService.record("ENGAGEMENT_ENDPOINTS_DERIVED", actor, "Engagement", engagementId.toString(),
                "created=" + created + ",bound=" + bound, e.getTenantId());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("engagementId", engagementId.toString());
        out.put("created", created);
        out.put("bound", bound);
        out.put("endpoints", listEndpoints(engagementId));
        out.put("cue", "Derived endpoints + bound findings by location (Wave 62)");
        return out;
    }

    private RemediationCampaignEntity requireEngagement(UUID id) {
        return campaignRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Engagement not found"));
    }

    private Map<String, Object> testView(EngagementTestEntity t) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", t.getId().toString());
        m.put("engagementId", t.getEngagementId().toString());
        m.put("scanId", t.getScanId() == null ? null : t.getScanId().toString());
        m.put("name", t.getName());
        m.put("testType", t.getTestType());
        m.put("tool", t.getTool());
        m.put("findingCount", testFindingService.countForTest(t.getId()));
        m.put("findingIds", testFindingService.findingIdsForTest(t.getId(), 20));
        m.put("createdAt", t.getCreatedAt() == null ? null : t.getCreatedAt().toString());
        return m;
    }

    private Map<String, Object> endpointView(EngagementEndpointEntity e) {
        long live = endpointFindingService.countForEndpoint(e.getId());
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("engagementId", e.getEngagementId().toString());
        m.put("host", e.getHost());
        m.put("path", e.getPath());
        m.put("method", e.getMethod());
        m.put("findingsCount", (int) live);
        m.put("findingCount", live);
        m.put("findingIds", endpointFindingService.findingIdsForEndpoint(e.getId(), 20));
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        return m;
    }

    private static String endpointKey(String method, String host, String path) {
        String m = method == null || method.isBlank() ? "GET" : method;
        String h = host == null ? "" : host;
        String p = path == null || path.isBlank() ? "/" : path;
        return m + "|" + h + "|" + p;
    }

    private static boolean isWebLike(FindingEntity f) {
        if (f == null) return false;
        FindingCategory c = f.getCategory();
        if (c == FindingCategory.DAST || c == FindingCategory.ZERO_TRUST || c == FindingCategory.MISCONFIG) {
            return true;
        }
        String loc = f.getLocation() == null ? "" : f.getLocation().toLowerCase(Locale.ROOT);
        return loc.startsWith("http://") || loc.startsWith("https://") || loc.contains("/api/");
    }

    private static ParsedEndpoint parseLocation(String location) {
        if (location == null || location.isBlank()) return null;
        String loc = location.trim();
        try {
            if (loc.startsWith("http://") || loc.startsWith("https://")) {
                URI uri = URI.create(loc);
                String host = uri.getHost() == null ? loc : uri.getHost();
                String path = uri.getPath() == null || uri.getPath().isBlank() ? "/" : uri.getPath();
                return new ParsedEndpoint(host, path, "GET");
            }
        } catch (Exception ignored) {
        }
        if (loc.contains("/")) {
            int slash = loc.indexOf('/');
            if (slash > 0) {
                return new ParsedEndpoint(loc.substring(0, slash), loc.substring(slash), "GET");
            }
            return new ParsedEndpoint(null, loc.startsWith("/") ? loc : "/" + loc, "GET");
        }
        return new ParsedEndpoint(loc, "/", "GET");
    }

    private static UUID parseUuid(Object raw) {
        if (raw == null) return null;
        String s = raw.toString().trim();
        if (s.isBlank() || "null".equalsIgnoreCase(s)) return null;
        return UUID.fromString(s);
    }

    private record ParsedEndpoint(String host, String path, String method) {}
}
