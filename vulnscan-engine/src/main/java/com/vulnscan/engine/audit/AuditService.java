package com.vulnscan.engine.audit;

import com.vulnscan.core.entity.AuditEventEntity;
import com.vulnscan.core.repository.AuditEventRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class AuditService {
    private final AuditEventRepository repository;

    public AuditService(AuditEventRepository repository) {
        this.repository = repository;
    }

    @Transactional
    public void record(String action, String actor, String resourceType, String resourceId, String details) {
        record(action, actor, resourceType, resourceId, details, null);
    }

    @Transactional
    public void record(String action, String actor, String resourceType, String resourceId, String details,
                       UUID tenantId) {
        AuditEventEntity e = new AuditEventEntity();
        e.setId(UUID.randomUUID());
        e.setAction(action);
        e.setActor(actor == null ? "system" : actor);
        e.setResourceType(resourceType);
        e.setResourceId(resourceId);
        e.setDetails(details);
        e.setTenantId(tenantId);
        e.setCreatedAt(Instant.now());
        repository.save(e);
    }

    public List<AuditEventEntity> recent() {
        return recent(null);
    }

    /** When {@code tenantId} is set, only that tenant's events (soft-tenant SIEM scope). */
    public List<AuditEventEntity> recent(UUID tenantId) {
        if (tenantId == null) {
            return repository.findTop100ByOrderByCreatedAtDesc();
        }
        return repository.findTop100ByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    public List<AuditEventEntity> exportSince(Instant since, int limit) {
        return exportSince(since, limit, null);
    }

    /** SIEM-friendly export: events after {@code since}, ascending, capped; optional tenant scope. */
    public List<AuditEventEntity> exportSince(Instant since, int limit, UUID tenantId) {
        Instant from = since == null ? Instant.EPOCH : since;
        int lim = Math.min(Math.max(limit, 1), 5000);
        PageRequest page = PageRequest.of(0, lim);
        if (tenantId == null) {
            return repository.findByCreatedAtAfterOrderByCreatedAtAsc(from, page);
        }
        return repository.findByTenantIdAndCreatedAtAfterOrderByCreatedAtAsc(tenantId, from, page);
    }

    public Map<String, Object> toSiemLine(AuditEventEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ts", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("action", e.getAction());
        m.put("actor", e.getActor());
        m.put("tenantId", e.getTenantId() == null ? null : e.getTenantId().toString());
        m.put("resourceType", e.getResourceType());
        m.put("resourceId", e.getResourceId());
        m.put("details", e.getDetails());
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("source", "vulnscan");
        return m;
    }
}
