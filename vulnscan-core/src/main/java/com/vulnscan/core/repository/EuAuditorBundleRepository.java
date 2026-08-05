package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuAuditorBundleEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EuAuditorBundleRepository extends JpaRepository<EuAuditorBundleEntity, UUID> {
    Optional<EuAuditorBundleEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    List<EuAuditorBundleEntity> findAllByOrderByCreatedAtDesc();
    List<EuAuditorBundleEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
