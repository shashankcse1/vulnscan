package com.vulnscan.engine.engagement;

import com.vulnscan.core.entity.EngagementChecklistItemEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.repository.EngagementChecklistItemRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 56 — DefectDojo engagement program depth: lifecycle transitions, metrics, checklist.
 */
@Service
public class EngagementProgramService {

    private static final Set<String> ALLOWED = Set.of("OPEN", "IN_PROGRESS", "CLOSED");
    private static final List<String> DEFAULT_CHECKLIST = List.of(
            "Scope defined",
            "Findings triaged",
            "Retest complete",
            "Report delivered"
    );

    private final RemediationCampaignRepository campaignRepository;
    private final EngagementChecklistItemRepository checklistRepository;
    private final RemediationClosureService closureService;
    private final AuditService auditService;

    public EngagementProgramService(RemediationCampaignRepository campaignRepository,
                                    EngagementChecklistItemRepository checklistRepository,
                                    RemediationClosureService closureService,
                                    AuditService auditService) {
        this.campaignRepository = campaignRepository;
        this.checklistRepository = checklistRepository;
        this.closureService = closureService;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> transition(UUID id, Map<String, Object> body, String actor) {
        RemediationCampaignEntity e = require(id);
        String target = body == null || body.get("status") == null
                ? null : String.valueOf(body.get("status")).trim().toUpperCase(Locale.ROOT);
        if (target == null || !ALLOWED.contains(target)) {
            throw new IllegalArgumentException("status must be OPEN|IN_PROGRESS|CLOSED");
        }
        String current = normalize(e.getStatus());
        if (current.equals(target)) {
            Map<String, Object> same = viewLifecycle(e);
            same.put("unchanged", true);
            same.put("cue", "Engagement already in status " + target);
            return same;
        }
        if ("CLOSED".equals(target)) {
            String reason = body.get("closureReason") == null ? null
                    : String.valueOf(body.get("closureReason")).trim();
            if (reason == null || reason.isBlank()) {
                throw new IllegalArgumentException("closureReason required when closing");
            }
            e.setStatus("CLOSED");
            e.setClosedAt(Instant.now());
            e.setClosedBy(actor);
            e.setClosureReason(reason);
            if (e.getStartedAt() == null) e.setStartedAt(e.getCreatedAt() == null ? Instant.now() : e.getCreatedAt());
        } else if ("IN_PROGRESS".equals(target)) {
            if ("CLOSED".equals(current)) {
                throw new IllegalArgumentException("CLOSED engagements must reopen first");
            }
            e.setStatus("IN_PROGRESS");
            if (e.getStartedAt() == null) e.setStartedAt(Instant.now());
            e.setClosedAt(null);
            e.setClosedBy(null);
            e.setClosureReason(null);
        } else { // OPEN
            if ("CLOSED".equals(current)) {
                throw new IllegalArgumentException("Use POST /engagements/{id}/reopen for CLOSED→OPEN");
            }
            e.setStatus("OPEN");
            e.setClosedAt(null);
            e.setClosedBy(null);
            e.setClosureReason(null);
        }
        e.setUpdatedAt(Instant.now());
        campaignRepository.save(e);
        auditService.record("ENGAGEMENT_TRANSITION", actor, "Engagement", id.toString(),
                current + "→" + target, e.getTenantId());
        Map<String, Object> out = viewLifecycle(e);
        out.put("from", current);
        out.put("to", target);
        out.put("cue", "Engagement lifecycle transition applied");
        return out;
    }

    @Transactional
    public Map<String, Object> reopen(UUID id, Map<String, Object> body, String actor) {
        RemediationCampaignEntity e = require(id);
        String current = normalize(e.getStatus());
        if (!"CLOSED".equals(current)) {
            throw new IllegalArgumentException("Only CLOSED engagements can be reopened (current=" + current + ")");
        }
        e.setStatus("IN_PROGRESS");
        e.setClosedAt(null);
        e.setClosedBy(null);
        String note = body == null || body.get("note") == null ? null : String.valueOf(body.get("note")).trim();
        e.setClosureReason(note == null || note.isBlank() ? null : "reopened: " + note);
        if (e.getStartedAt() == null) e.setStartedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        campaignRepository.save(e);
        auditService.record("ENGAGEMENT_REOPENED", actor, "Engagement", id.toString(),
                note == null ? "" : note, e.getTenantId());
        Map<String, Object> out = viewLifecycle(e);
        out.put("reopened", true);
        out.put("cue", "Engagement reopened to IN_PROGRESS");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> metrics(UUID id) {
        Map<String, Object> health = closureService.engagementHealth(id);
        RemediationCampaignEntity e = require(id);
        List<EngagementChecklistItemEntity> items =
                checklistRepository.findByEngagementIdOrderBySortOrderAscCreatedAtAsc(id);
        long checklistOpen = items.stream().filter(i -> !"DONE".equalsIgnoreCase(i.getStatus())).count();
        long checklistDone = items.size() - checklistOpen;
        Map<String, Object> out = new LinkedHashMap<>(health);
        out.put("startedAt", e.getStartedAt() == null ? null : e.getStartedAt().toString());
        out.put("closedAt", e.getClosedAt() == null ? null : e.getClosedAt().toString());
        out.put("closedBy", e.getClosedBy());
        out.put("closureReason", e.getClosureReason());
        out.put("checklistTotal", items.size());
        out.put("checklistDone", checklistDone);
        out.put("checklistOpen", checklistOpen);
        out.put("checklistProgressPct", items.isEmpty() ? 100
                : (int) Math.round(100.0 * checklistDone / items.size()));
        int open = ((Number) health.getOrDefault("open", 0)).intValue();
        int fixed = ((Number) health.getOrDefault("fixed", 0)).intValue();
        int total = Math.max(1, open + fixed);
        out.put("remediationPct", (int) Math.round(100.0 * fixed / total));
        out.put("cue", "Engagement metrics — live findings + checklist progress");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listChecklist(UUID engagementId) {
        require(engagementId);
        List<Map<String, Object>> items = checklistRepository
                .findByEngagementIdOrderBySortOrderAscCreatedAtAsc(engagementId)
                .stream().map(this::itemView).toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("engagementId", engagementId.toString());
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Engagement checklist — DefectDojo-style program tasks");
        return out;
    }

    @Transactional
    public Map<String, Object> addChecklistItem(UUID engagementId, Map<String, Object> body, String actor) {
        require(engagementId);
        String title = body == null || body.get("title") == null ? null
                : String.valueOf(body.get("title")).trim();
        if (title == null || title.isBlank()) {
            throw new IllegalArgumentException("title required");
        }
        List<EngagementChecklistItemEntity> existing =
                checklistRepository.findByEngagementIdOrderBySortOrderAscCreatedAtAsc(engagementId);
        EngagementChecklistItemEntity item = new EngagementChecklistItemEntity();
        item.setId(UUID.randomUUID());
        item.setEngagementId(engagementId);
        item.setTitle(title);
        item.setStatus("OPEN");
        if (body != null && body.get("assignee") != null) {
            item.setAssignee(String.valueOf(body.get("assignee")).trim());
        }
        item.setSortOrder(existing.size());
        item.setCreatedAt(Instant.now());
        item.setUpdatedAt(Instant.now());
        checklistRepository.save(item);
        auditService.record("ENGAGEMENT_CHECKLIST_ADD", actor, "Engagement", engagementId.toString(),
                title, null);
        Map<String, Object> out = listChecklist(engagementId);
        out.put("added", itemView(item));
        return out;
    }

    @Transactional
    public Map<String, Object> completeChecklistItem(UUID engagementId, UUID itemId, String actor) {
        EngagementChecklistItemEntity item = requireItem(engagementId, itemId);
        item.setStatus("DONE");
        item.setCompletedAt(Instant.now());
        item.setCompletedBy(actor);
        item.setUpdatedAt(Instant.now());
        checklistRepository.save(item);
        Map<String, Object> out = itemView(item);
        out.put("cue", "Checklist item completed");
        return out;
    }

    @Transactional
    public Map<String, Object> reopenChecklistItem(UUID engagementId, UUID itemId, String actor) {
        EngagementChecklistItemEntity item = requireItem(engagementId, itemId);
        item.setStatus("OPEN");
        item.setCompletedAt(null);
        item.setCompletedBy(null);
        item.setUpdatedAt(Instant.now());
        checklistRepository.save(item);
        Map<String, Object> out = itemView(item);
        out.put("cue", "Checklist item reopened");
        return out;
    }

    @Transactional
    public void seedDefaultChecklist(UUID engagementId) {
        List<EngagementChecklistItemEntity> existing =
                checklistRepository.findByEngagementIdOrderBySortOrderAscCreatedAtAsc(engagementId);
        if (!existing.isEmpty()) return;
        int order = 0;
        Instant now = Instant.now();
        List<EngagementChecklistItemEntity> batch = new ArrayList<>();
        for (String title : DEFAULT_CHECKLIST) {
            EngagementChecklistItemEntity item = new EngagementChecklistItemEntity();
            item.setId(UUID.randomUUID());
            item.setEngagementId(engagementId);
            item.setTitle(title);
            item.setStatus("OPEN");
            item.setSortOrder(order++);
            item.setCreatedAt(now);
            item.setUpdatedAt(now);
            batch.add(item);
        }
        checklistRepository.saveAll(batch);
    }

    private RemediationCampaignEntity require(UUID id) {
        return campaignRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Engagement not found"));
    }

    private EngagementChecklistItemEntity requireItem(UUID engagementId, UUID itemId) {
        EngagementChecklistItemEntity item = checklistRepository.findById(itemId)
                .orElseThrow(() -> new IllegalArgumentException("Checklist item not found"));
        if (!engagementId.equals(item.getEngagementId())) {
            throw new IllegalArgumentException("Checklist item not in engagement");
        }
        return item;
    }

    private Map<String, Object> viewLifecycle(RemediationCampaignEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("title", e.getTitle());
        m.put("status", e.getStatus());
        m.put("startedAt", e.getStartedAt() == null ? null : e.getStartedAt().toString());
        m.put("closedAt", e.getClosedAt() == null ? null : e.getClosedAt().toString());
        m.put("closedBy", e.getClosedBy());
        m.put("closureReason", e.getClosureReason());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        return m;
    }

    private Map<String, Object> itemView(EngagementChecklistItemEntity i) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", i.getId().toString());
        m.put("engagementId", i.getEngagementId().toString());
        m.put("title", i.getTitle());
        m.put("status", i.getStatus());
        m.put("assignee", i.getAssignee());
        m.put("dueAt", i.getDueAt() == null ? null : i.getDueAt().toString());
        m.put("completedAt", i.getCompletedAt() == null ? null : i.getCompletedAt().toString());
        m.put("completedBy", i.getCompletedBy());
        m.put("sortOrder", i.getSortOrder());
        return m;
    }

    private static String normalize(String status) {
        if (status == null || status.isBlank()) return "OPEN";
        String s = status.trim().toUpperCase(Locale.ROOT);
        return ALLOWED.contains(s) ? s : "OPEN";
    }
}
