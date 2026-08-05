package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KubescapeSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface KubescapeSyncRunRepository extends JpaRepository<KubescapeSyncRunEntity, UUID> {
    List<KubescapeSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<KubescapeSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
