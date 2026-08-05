package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AirGapSignedBundleSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface AirGapSignedBundleSyncRunRepository
        extends JpaRepository<AirGapSignedBundleSyncRunEntity, UUID> {
    List<AirGapSignedBundleSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<AirGapSignedBundleSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
