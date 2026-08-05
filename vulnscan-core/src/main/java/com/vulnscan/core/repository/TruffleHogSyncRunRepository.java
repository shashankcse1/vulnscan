package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TruffleHogSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface TruffleHogSyncRunRepository extends JpaRepository<TruffleHogSyncRunEntity, UUID> {
    List<TruffleHogSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<TruffleHogSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
