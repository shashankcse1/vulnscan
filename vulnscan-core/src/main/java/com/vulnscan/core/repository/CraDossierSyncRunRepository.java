package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraDossierSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraDossierSyncRunRepository extends JpaRepository<CraDossierSyncRunEntity, UUID> {
    List<CraDossierSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<CraDossierSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
