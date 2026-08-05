package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuvdSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuvdSyncRunRepository extends JpaRepository<EuvdSyncRunEntity, UUID> {
    List<EuvdSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<EuvdSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
