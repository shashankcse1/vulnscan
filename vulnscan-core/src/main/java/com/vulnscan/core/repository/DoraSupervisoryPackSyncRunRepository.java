package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DoraSupervisoryPackSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface DoraSupervisoryPackSyncRunRepository extends JpaRepository<DoraSupervisoryPackSyncRunEntity, UUID> {
    List<DoraSupervisoryPackSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<DoraSupervisoryPackSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
