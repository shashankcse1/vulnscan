package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AsmWarehouseAssetEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AsmWarehouseAssetRepository extends JpaRepository<AsmWarehouseAssetEntity, UUID> {
    Optional<AsmWarehouseAssetEntity> findByTenantIdAndAssetId(UUID tenantId, UUID assetId);
    Optional<AsmWarehouseAssetEntity> findByAssetId(UUID assetId);
    List<AsmWarehouseAssetEntity> findAllByOrderByRiskScoreDescAssetNameAsc();
    List<AsmWarehouseAssetEntity> findByTenantIdOrderByRiskScoreDescAssetNameAsc(UUID tenantId);
    long countByPublicExposureTrue();
    long countBySource(String source);
}
