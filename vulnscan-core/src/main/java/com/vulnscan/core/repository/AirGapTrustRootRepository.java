package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AirGapTrustRootEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AirGapTrustRootRepository extends JpaRepository<AirGapTrustRootEntity, UUID> {
    List<AirGapTrustRootEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<AirGapTrustRootEntity> findAllByOrderByCreatedAtDesc();
    Optional<AirGapTrustRootEntity> findByTenantIdAndKeyIdAndStatus(UUID tenantId, String keyId, String status);
    List<AirGapTrustRootEntity> findByTenantIdAndStatusOrderByCreatedAtDesc(UUID tenantId, String status);
}
