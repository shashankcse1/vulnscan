package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ThreatIntelSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface ThreatIntelSyncRunRepository extends JpaRepository<ThreatIntelSyncRunEntity, UUID> {
    List<ThreatIntelSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<ThreatIntelSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
