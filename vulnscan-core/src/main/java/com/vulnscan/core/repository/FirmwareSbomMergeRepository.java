package com.vulnscan.core.repository;

import com.vulnscan.core.entity.FirmwareSbomMergeEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface FirmwareSbomMergeRepository extends JpaRepository<FirmwareSbomMergeEntity, UUID> {
    List<FirmwareSbomMergeEntity> findAllByOrderByCreatedAtDesc();
    List<FirmwareSbomMergeEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<FirmwareSbomMergeEntity> findByFirmwareSbomIdOrderByCreatedAtDesc(UUID firmwareSbomId);
}
