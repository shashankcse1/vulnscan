package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ZapAfSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface ZapAfSyncRunRepository extends JpaRepository<ZapAfSyncRunEntity, UUID> {
    List<ZapAfSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<ZapAfSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
