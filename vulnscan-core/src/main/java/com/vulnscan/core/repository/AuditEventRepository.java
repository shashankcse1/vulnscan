package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AuditEventEntity;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface AuditEventRepository extends JpaRepository<AuditEventEntity, UUID> {
    List<AuditEventEntity> findTop100ByOrderByCreatedAtDesc();

    List<AuditEventEntity> findTop100ByTenantIdOrderByCreatedAtDesc(UUID tenantId);

    List<AuditEventEntity> findByCreatedAtAfterOrderByCreatedAtAsc(Instant since, Pageable pageable);

    List<AuditEventEntity> findByTenantIdAndCreatedAtAfterOrderByCreatedAtAsc(
            UUID tenantId, Instant since, Pageable pageable);
}
