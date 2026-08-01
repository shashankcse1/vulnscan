package com.vulnscan.engine.finding;

import com.vulnscan.core.entity.FindingCommentEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingCommentRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 34 — DefectDojo-style finding comments + activity timeline.
 */
@Service
public class FindingCommentService {

    private final FindingCommentRepository commentRepository;
    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public FindingCommentService(FindingCommentRepository commentRepository,
                                 FindingRepository findingRepository,
                                 AuditService auditService) {
        this.commentRepository = commentRepository;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    public List<Map<String, Object>> listComments(UUID findingId) {
        requireFinding(findingId);
        return commentRepository.findByFindingIdOrderByCreatedAtAsc(findingId).stream()
                .map(this::commentView).toList();
    }

    @Transactional
    public Map<String, Object> addComment(UUID findingId, String body, String author, UUID tenantId) {
        FindingEntity f = requireFinding(findingId);
        if (body == null || body.isBlank()) {
            throw new IllegalArgumentException("body is required");
        }
        FindingCommentEntity c = new FindingCommentEntity();
        c.setId(UUID.randomUUID());
        c.setFindingId(findingId);
        c.setAuthor(author == null || author.isBlank() ? "anonymous" : author);
        c.setBody(body.trim());
        c.setTenantId(tenantId != null ? tenantId : f.getTenantId());
        c.setCreatedAt(Instant.now());
        commentRepository.save(c);
        auditService.record("FINDING_COMMENT", c.getAuthor(), "Finding", findingId.toString(),
                body.length() > 120 ? body.substring(0, 120) + "…" : body, c.getTenantId());
        Map<String, Object> out = commentView(c);
        out.put("cue", "DefectDojo-style finding comment");
        return out;
    }

    public Map<String, Object> activity(UUID findingId) {
        FindingEntity f = requireFinding(findingId);
        List<Map<String, Object>> timeline = new ArrayList<>();
        Map<String, Object> created = new LinkedHashMap<>();
        created.put("type", "created");
        created.put("at", f.getFirstSeen() == null ? null : f.getFirstSeen().toString());
        created.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
        created.put("status", f.getStatus() == null ? null : f.getStatus().name());
        timeline.add(created);
        if (f.getAssignee() != null && !f.getAssignee().isBlank()) {
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("type", "assigned");
            a.put("assignee", f.getAssignee());
            a.put("at", f.getLastSeen() == null ? null : f.getLastSeen().toString());
            timeline.add(a);
        }
        for (FindingCommentEntity c : commentRepository.findByFindingIdOrderByCreatedAtAsc(findingId)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("type", "comment");
            row.put("id", c.getId().toString());
            row.put("author", c.getAuthor());
            row.put("body", c.getBody());
            row.put("at", c.getCreatedAt() == null ? null : c.getCreatedAt().toString());
            timeline.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingId", findingId.toString());
        out.put("title", f.getTitle());
        out.put("status", f.getStatus() == null ? null : f.getStatus().name());
        out.put("assignee", f.getAssignee());
        out.put("activity", timeline);
        out.put("cue", "Finding activity timeline — comments + status cues");
        return out;
    }

    private FindingEntity requireFinding(UUID id) {
        return findingRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Finding not found"));
    }

    private Map<String, Object> commentView(FindingCommentEntity c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", c.getId().toString());
        m.put("findingId", c.getFindingId().toString());
        m.put("author", c.getAuthor());
        m.put("body", c.getBody());
        m.put("createdAt", c.getCreatedAt() == null ? null : c.getCreatedAt().toString());
        return m;
    }
}
