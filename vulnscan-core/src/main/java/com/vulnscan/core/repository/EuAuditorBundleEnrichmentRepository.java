package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuAuditorBundleEnrichmentEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuAuditorBundleEnrichmentRepository extends JpaRepository<EuAuditorBundleEnrichmentEntity, UUID> {
    List<EuAuditorBundleEnrichmentEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuAuditorBundleEnrichmentEntity> findAllByOrderByCreatedAtDesc();
}
