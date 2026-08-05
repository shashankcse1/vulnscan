package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AirGapSignedBundleEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface AirGapSignedBundleRepository extends JpaRepository<AirGapSignedBundleEntity, UUID> {
    List<AirGapSignedBundleEntity> findAllByOrderByCreatedAtDesc();
    List<AirGapSignedBundleEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
