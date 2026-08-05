package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SpdxLicenseSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SpdxLicenseSyncRunRepository extends JpaRepository<SpdxLicenseSyncRunEntity, UUID> {
    List<SpdxLicenseSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<SpdxLicenseSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
