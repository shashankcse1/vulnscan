package com.vulnscan.core.repository;

import com.vulnscan.core.entity.NucleiCloudSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface NucleiCloudSyncRunRepository extends JpaRepository<NucleiCloudSyncRunEntity, UUID> {
    List<NucleiCloudSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<NucleiCloudSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
