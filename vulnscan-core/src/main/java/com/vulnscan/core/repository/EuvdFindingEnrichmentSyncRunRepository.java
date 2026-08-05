package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuvdFindingEnrichmentSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuvdFindingEnrichmentSyncRunRepository extends JpaRepository<EuvdFindingEnrichmentSyncRunEntity, UUID> {
    List<EuvdFindingEnrichmentSyncRunEntity> findAllByOrderByCreatedAtDesc();

    List<EuvdFindingEnrichmentSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
