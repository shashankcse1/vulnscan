package com.vulnscan.core.repository;

import com.vulnscan.core.entity.FirmwareSbomSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface FirmwareSbomSyncRunRepository extends JpaRepository<FirmwareSbomSyncRunEntity, UUID> {
    List<FirmwareSbomSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<FirmwareSbomSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
