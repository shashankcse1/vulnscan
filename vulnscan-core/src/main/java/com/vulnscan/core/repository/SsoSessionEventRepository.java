package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SsoSessionEventEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SsoSessionEventRepository extends JpaRepository<SsoSessionEventEntity, UUID> {
    List<SsoSessionEventEntity> findAllByOrderByCreatedAtDesc();
    List<SsoSessionEventEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<SsoSessionEventEntity> findBySessionIdOrderByCreatedAtDesc(UUID sessionId);
}
