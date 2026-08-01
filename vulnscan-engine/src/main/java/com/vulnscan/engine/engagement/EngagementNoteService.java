package com.vulnscan.engine.engagement;

import com.vulnscan.core.entity.EngagementNoteEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.repository.EngagementNoteRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 61 — DefectDojo-style engagement notes (distinct from Wave 34 finding comments).
 */
@Service
public class EngagementNoteService {

    private final EngagementNoteRepository noteRepository;
    private final RemediationCampaignRepository campaignRepository;
    private final AuditService auditService;

    public EngagementNoteService(EngagementNoteRepository noteRepository,
                                 RemediationCampaignRepository campaignRepository,
                                 AuditService auditService) {
        this.noteRepository = noteRepository;
        this.campaignRepository = campaignRepository;
        this.auditService = auditService;
    }

    public Map<String, Object> list(UUID engagementId, int limit) {
        RemediationCampaignEntity e = require(engagementId);
        int lim = Math.max(1, Math.min(limit <= 0 ? 50 : limit, 200));
        List<Map<String, Object>> notes = noteRepository.findByEngagementIdOrderByCreatedAtDesc(engagementId)
                .stream()
                .limit(lim)
                .map(this::toView)
                .toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("engagementId", engagementId.toString());
        out.put("title", e.getTitle());
        out.put("count", notes.size());
        out.put("total", noteRepository.countByEngagementId(engagementId));
        out.put("notes", notes);
        out.put("cue", "DefectDojo engagement notes lite");
        return out;
    }

    @Transactional
    public Map<String, Object> add(UUID engagementId, Map<String, Object> body, String actor, UUID tenantId) {
        RemediationCampaignEntity e = require(engagementId);
        String text = body == null || body.get("body") == null ? null : String.valueOf(body.get("body")).trim();
        if (text == null || text.isBlank()) {
            throw new IllegalArgumentException("body is required");
        }
        if (text.length() > 8192) text = text.substring(0, 8192);
        EngagementNoteEntity n = new EngagementNoteEntity();
        n.setId(UUID.randomUUID());
        n.setEngagementId(engagementId);
        n.setTenantId(tenantId != null ? tenantId : e.getTenantId());
        n.setAuthor(actor);
        n.setBody(text);
        n.setCreatedAt(Instant.now());
        noteRepository.save(n);
        auditService.record("ENGAGEMENT_NOTE_ADDED", actor, "Engagement", engagementId.toString(),
                text.length() > 80 ? text.substring(0, 80) + "…" : text, e.getTenantId());
        Map<String, Object> out = toView(n);
        out.put("cue", "Engagement note added");
        return out;
    }

    public long count(UUID engagementId) {
        return noteRepository.countByEngagementId(engagementId);
    }

    private RemediationCampaignEntity require(UUID id) {
        return campaignRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Engagement not found"));
    }

    private Map<String, Object> toView(EngagementNoteEntity n) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", n.getId().toString());
        m.put("engagementId", n.getEngagementId().toString());
        m.put("author", n.getAuthor());
        m.put("body", n.getBody());
        m.put("createdAt", n.getCreatedAt() == null ? null : n.getCreatedAt().toString());
        return m;
    }
}
