package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuAuditorBundleEnrichmentSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuAuditorBundleEnrichmentSyncRunRepository extends JpaRepository<EuAuditorBundleEnrichmentSyncRunEntity, UUID> {
    List<EuAuditorBundleEnrichmentSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuAuditorBundleEnrichmentSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
