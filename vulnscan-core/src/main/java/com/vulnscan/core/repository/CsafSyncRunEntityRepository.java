package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CsafSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CsafSyncRunEntityRepository extends JpaRepository<CsafSyncRunEntity, UUID> {
    List<CsafSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<CsafSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
