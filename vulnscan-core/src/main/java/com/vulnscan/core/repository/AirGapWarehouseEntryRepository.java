package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AirGapWarehouseEntryEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AirGapWarehouseEntryRepository extends JpaRepository<AirGapWarehouseEntryEntity, UUID> {
    List<AirGapWarehouseEntryEntity> findAllByOrderByCreatedAtDesc();
    List<AirGapWarehouseEntryEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    Optional<AirGapWarehouseEntryEntity> findFirstByTenantIdAndActiveTrueOrderByCreatedAtDesc(UUID tenantId);
}
