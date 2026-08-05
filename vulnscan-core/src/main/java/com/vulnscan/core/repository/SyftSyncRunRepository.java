package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SyftSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SyftSyncRunRepository extends JpaRepository<SyftSyncRunEntity, UUID> {
    List<SyftSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<SyftSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
