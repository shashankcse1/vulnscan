package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DockleSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface DockleSyncRunRepository extends JpaRepository<DockleSyncRunEntity, UUID> {
    List<DockleSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<DockleSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
