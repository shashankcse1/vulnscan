package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuAuditorBundleSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuAuditorBundleSyncRunRepository extends JpaRepository<EuAuditorBundleSyncRunEntity, UUID> {
    List<EuAuditorBundleSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<EuAuditorBundleSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
