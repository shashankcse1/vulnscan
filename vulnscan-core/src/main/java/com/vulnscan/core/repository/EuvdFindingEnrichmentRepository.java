package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuvdFindingEnrichmentEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EuvdFindingEnrichmentRepository extends JpaRepository<EuvdFindingEnrichmentEntity, UUID> {
    List<EuvdFindingEnrichmentEntity> findAllByOrderByEnrichedAtDesc();

    List<EuvdFindingEnrichmentEntity> findByTenantIdOrderByEnrichedAtDesc(UUID tenantId);

    Optional<EuvdFindingEnrichmentEntity> findByTenantIdAndFindingId(UUID tenantId, UUID findingId);

    Optional<EuvdFindingEnrichmentEntity> findByFindingId(UUID findingId);

    long countByStatus(String status);

    long countByTenantIdAndStatus(UUID tenantId, String status);
}
