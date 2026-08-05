package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuQesHandoffSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuQesHandoffSyncRunRepository extends JpaRepository<EuQesHandoffSyncRunEntity, UUID> {
    List<EuQesHandoffSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuQesHandoffSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
