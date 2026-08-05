package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KubeBenchSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface KubeBenchSyncRunRepository extends JpaRepository<KubeBenchSyncRunEntity, UUID> {
    List<KubeBenchSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<KubeBenchSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
