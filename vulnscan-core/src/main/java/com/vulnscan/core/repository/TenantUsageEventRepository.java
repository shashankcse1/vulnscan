package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TenantUsageEventEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface TenantUsageEventRepository extends JpaRepository<TenantUsageEventEntity, UUID> {
    List<TenantUsageEventEntity> findTop50ByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
