package com.vulnscan.engine.audit;

import com.vulnscan.core.entity.AuditEventEntity;
import com.vulnscan.core.repository.AuditEventRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.Pageable;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuditServiceTest {

    @Mock AuditEventRepository repository;
    @InjectMocks AuditService auditService;

    @Test
    void exportSinceCapsLimitAndMapsSiemLine() {
        AuditEventEntity e = new AuditEventEntity();
        e.setId(UUID.randomUUID());
        e.setAction("SCAN_STARTED");
        e.setActor("admin");
        e.setResourceType("Scan");
        e.setResourceId("s1");
        e.setDetails("ok");
        e.setCreatedAt(Instant.parse("2026-01-01T00:00:00Z"));
        when(repository.findByCreatedAtAfterOrderByCreatedAtAsc(any(), any())).thenReturn(List.of(e));

        Instant since = Instant.parse("2025-12-01T00:00:00Z");
        List<AuditEventEntity> out = auditService.exportSince(since, 99999);
        assertEquals(1, out.size());

        ArgumentCaptor<Pageable> page = ArgumentCaptor.forClass(Pageable.class);
        verify(repository).findByCreatedAtAfterOrderByCreatedAtAsc(eq(since), page.capture());
        assertEquals(5000, page.getValue().getPageSize());

        Map<String, Object> line = auditService.toSiemLine(e);
        assertEquals("SCAN_STARTED", line.get("action"));
        assertEquals("admin", line.get("actor"));
        assertTrue(line.containsKey("ts"));
        assertTrue(line.containsKey("id"));
        assertEquals("vulnscan", line.get("source"));
    }

    @Test
    void exportSinceScopesByTenant() {
        UUID tenant = UUID.randomUUID();
        Instant since = Instant.parse("2025-12-01T00:00:00Z");
        when(repository.findByTenantIdAndCreatedAtAfterOrderByCreatedAtAsc(eq(tenant), eq(since), any()))
                .thenReturn(List.of());
        auditService.exportSince(since, 10, tenant);
        verify(repository).findByTenantIdAndCreatedAtAfterOrderByCreatedAtAsc(eq(tenant), eq(since), any());
    }
}
