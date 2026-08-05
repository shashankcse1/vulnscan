package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CheckovCloudSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CheckovCloudSyncRunRepository extends JpaRepository<CheckovCloudSyncRunEntity, UUID> {
    List<CheckovCloudSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<CheckovCloudSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
