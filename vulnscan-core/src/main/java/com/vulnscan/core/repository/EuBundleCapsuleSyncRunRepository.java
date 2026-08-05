package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuBundleCapsuleSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuBundleCapsuleSyncRunRepository extends JpaRepository<EuBundleCapsuleSyncRunEntity, UUID> {
    List<EuBundleCapsuleSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuBundleCapsuleSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
