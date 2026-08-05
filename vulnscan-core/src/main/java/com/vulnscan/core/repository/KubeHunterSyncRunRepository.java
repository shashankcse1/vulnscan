package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KubeHunterSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface KubeHunterSyncRunRepository extends JpaRepository<KubeHunterSyncRunEntity, UUID> {
    List<KubeHunterSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<KubeHunterSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
