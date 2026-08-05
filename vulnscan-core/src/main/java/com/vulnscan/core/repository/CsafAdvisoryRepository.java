package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CsafAdvisoryEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CsafAdvisoryRepository extends JpaRepository<CsafAdvisoryEntity, UUID> {
    Optional<CsafAdvisoryEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<CsafAdvisoryEntity> findByRemoteIdAndTenantId(String remoteId, UUID tenantId);
    List<CsafAdvisoryEntity> findAllByOrderByCreatedAtDesc();
    List<CsafAdvisoryEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    long countByStatus(String status);
    long countByCategory(String category);
    long countByTenantIdAndStatus(UUID tenantId, String status);
    long countByTenantIdAndCategory(UUID tenantId, String category);
    long countBySource(String source);
}
