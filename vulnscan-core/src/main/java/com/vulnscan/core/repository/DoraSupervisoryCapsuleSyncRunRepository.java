package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DoraSupervisoryCapsuleSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface DoraSupervisoryCapsuleSyncRunRepository extends JpaRepository<DoraSupervisoryCapsuleSyncRunEntity, UUID> {
    List<DoraSupervisoryCapsuleSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<DoraSupervisoryCapsuleSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
