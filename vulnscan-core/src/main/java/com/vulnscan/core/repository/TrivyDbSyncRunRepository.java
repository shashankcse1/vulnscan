package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TrivyDbSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface TrivyDbSyncRunRepository extends JpaRepository<TrivyDbSyncRunEntity, UUID> {
    List<TrivyDbSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<TrivyDbSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
