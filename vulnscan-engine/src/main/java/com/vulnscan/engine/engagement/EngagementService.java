package com.vulnscan.engine.engagement;

import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.engine.audit.AuditService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 30 — DefectDojo Product→Engagement lite: Application = Product, Campaign = Engagement.
 * Wave 61 — engagement detail includes notes count/preview.
 */
@Service
public class EngagementService {

    private final RemediationCampaignRepository campaignRepository;
    private final ApplicationRepository applicationRepository;
    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final EngagementTreeService engagementTreeService;
    private final EngagementProgramService engagementProgramService;
    private final EngagementNoteService engagementNoteService;
    private final EngagementEndpointFindingService endpointFindingService;
    private final ObjectMapper objectMapper = new ObjectMapper();

    public EngagementService(RemediationCampaignRepository campaignRepository,
                             ApplicationRepository applicationRepository,
                             FindingRepository findingRepository,
                             AuditService auditService,
                             EngagementTreeService engagementTreeService,
                             EngagementProgramService engagementProgramService,
                             EngagementNoteService engagementNoteService,
                             @Lazy EngagementEndpointFindingService endpointFindingService) {
        this.campaignRepository = campaignRepository;
        this.applicationRepository = applicationRepository;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
        this.engagementTreeService = engagementTreeService;
        this.engagementProgramService = engagementProgramService;
        this.engagementNoteService = engagementNoteService;
        this.endpointFindingService = endpointFindingService;
    }

    public List<Map<String, Object>> list(UUID applicationId, UUID tenantId) {
        List<RemediationCampaignEntity> rows;
        if (applicationId != null) {
            rows = campaignRepository.findByApplicationIdOrderByCreatedAtDesc(applicationId);
        } else if (tenantId != null) {
            rows = campaignRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        } else {
            rows = campaignRepository.findTop50ByOrderByCreatedAtDesc();
        }
        return rows.stream().map(this::toView).toList();
    }

    public Map<String, Object> get(UUID id) {
        RemediationCampaignEntity e = campaignRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Engagement not found"));
        Map<String, Object> view = toView(e);
        view.put("findingIds", parseIds(e.getFindingIdsJson()));
        view.put("tests", engagementTreeService.listTests(id));
        view.put("endpoints", engagementTreeService.listEndpoints(id));
        view.put("checklist", engagementProgramService.listChecklist(id).get("items"));
        Map<String, Object> notes = engagementNoteService.list(id, 10);
        view.put("noteCount", notes.get("total"));
        view.put("notes", notes.get("notes"));
        view.put("endpointFindingBindings", endpointFindingService.countForEngagement(id));
        view.put("cue", "DefectDojo engagement — tests/endpoints/findings/notes (Wave 62) + checklist");
        return view;
    }

    @Transactional
    public Map<String, Object> create(Map<String, Object> body, UUID tenantId, String actor) {
        UUID applicationId = parseUuid(body == null ? null : body.get("applicationId"));
        if (applicationId != null) {
            applicationRepository.findById(applicationId)
                    .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        }
        String title = body == null || body.get("title") == null
                ? "Engagement" : String.valueOf(body.get("title"));
        String key = body == null || body.get("key") == null
                ? "engagement-" + UUID.randomUUID().toString().substring(0, 8)
                : String.valueOf(body.get("key"));
        String assignee = body == null || body.get("assignee") == null
                ? null : String.valueOf(body.get("assignee"));
        List<String> findingIds = new ArrayList<>();
        if (body != null && body.get("findingIds") instanceof List<?> list) {
            for (Object o : list) {
                if (o != null) findingIds.add(o.toString());
            }
        }
        RemediationCampaignEntity e = new RemediationCampaignEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setApplicationId(applicationId);
        e.setCampaignKey(key);
        e.setTitle(title);
        e.setStatus("OPEN");
        e.setAssignee(assignee);
        e.setPlaybookHint("engagement");
        e.setFindingIdsJson(toJson(findingIds));
        e.setFindingCount(findingIds.size());
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        campaignRepository.save(e);
        engagementProgramService.seedDefaultChecklist(e.getId());
        auditService.record("ENGAGEMENT_CREATED", actor, "Engagement", e.getId().toString(),
                e.getTitle(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("checklist", engagementProgramService.listChecklist(e.getId()).get("items"));
        out.put("cue", "DefectDojo Product→Engagement — Application linked, default checklist seeded");
        return out;
    }

    @Transactional
    public Map<String, Object> addFindings(UUID id, List<String> findingIds, String actor) {
        RemediationCampaignEntity e = campaignRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Engagement not found"));
        Set<String> merged = new LinkedHashSet<>(parseIds(e.getFindingIdsJson()));
        int added = 0;
        if (findingIds != null) {
            for (String fid : findingIds) {
                if (fid == null || fid.isBlank()) continue;
                try {
                    UUID uuid = UUID.fromString(fid.trim());
                    FindingEntity f = findingRepository.findById(uuid).orElse(null);
                    if (f == null) continue;
                    if (merged.add(uuid.toString())) added++;
                } catch (IllegalArgumentException ignored) {
                }
            }
        }
        e.setFindingIdsJson(toJson(new ArrayList<>(merged)));
        e.setFindingCount(merged.size());
        e.setUpdatedAt(Instant.now());
        campaignRepository.save(e);
        auditService.record("ENGAGEMENT_FINDINGS_ADDED", actor, "Engagement", id.toString(),
                "added=" + added, e.getTenantId());
        Map<String, Object> out = toView(e);
        out.put("added", added);
        return out;
    }

    private Map<String, Object> toView(RemediationCampaignEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("key", e.getCampaignKey());
        m.put("title", e.getTitle());
        m.put("status", e.getStatus());
        m.put("assignee", e.getAssignee());
        m.put("findingCount", e.getFindingCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        if (e.getApplicationId() != null) {
            applicationRepository.findById(e.getApplicationId())
                    .map(ApplicationEntity::getName)
                    .ifPresent(n -> m.put("applicationName", n));
        }
        m.put("tenantId", e.getTenantId() == null ? null : e.getTenantId().toString());
        m.put("ticketKey", e.getTicketKey());
        m.put("ticketUrl", e.getTicketUrl());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        m.put("startedAt", e.getStartedAt() == null ? null : e.getStartedAt().toString());
        m.put("closedAt", e.getClosedAt() == null ? null : e.getClosedAt().toString());
        m.put("closedBy", e.getClosedBy());
        m.put("closureReason", e.getClosureReason());
        m.put("product", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("engagement", e.getId().toString());
        return m;
    }

    private List<String> parseIds(String json) {
        if (json == null || json.isBlank()) return new ArrayList<>();
        try {
            return objectMapper.readValue(json,
                    objectMapper.getTypeFactory().constructCollectionType(List.class, String.class));
        } catch (Exception e) {
            return new ArrayList<>();
        }
    }

    private String toJson(List<String> ids) {
        try {
            return objectMapper.writeValueAsString(ids == null ? List.of() : ids);
        } catch (Exception e) {
            return "[]";
        }
    }

    private static UUID parseUuid(Object raw) {
        if (raw == null) return null;
        String s = raw.toString().trim();
        if (s.isBlank() || "null".equalsIgnoreCase(s)) return null;
        return UUID.fromString(s);
    }
}
