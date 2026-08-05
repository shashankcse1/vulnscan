package com.vulnscan.core.repository;

import com.vulnscan.core.entity.MsspIsolationDrillRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface MsspIsolationDrillRunRepository extends JpaRepository<MsspIsolationDrillRunEntity, UUID> {
    List<MsspIsolationDrillRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<MsspIsolationDrillRunEntity> findAllByOrderByCreatedAtDesc();
}
