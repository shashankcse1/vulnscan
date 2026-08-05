package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AirGapBundleRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface AirGapBundleRunRepository extends JpaRepository<AirGapBundleRunEntity, UUID> {
    List<AirGapBundleRunEntity> findAllByOrderByCreatedAtDesc();
    List<AirGapBundleRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
