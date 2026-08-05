package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraPublicTransparencyIndexEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CraPublicTransparencyIndexRepository extends JpaRepository<CraPublicTransparencyIndexEntity, UUID> {
    List<CraPublicTransparencyIndexEntity> findByTenantIdOrderByProductNameAsc(UUID tenantId);
    List<CraPublicTransparencyIndexEntity> findAllByOrderByProductNameAsc();
    Optional<CraPublicTransparencyIndexEntity> findByTenantIdAndProductRemoteId(UUID tenantId, String productRemoteId);
    List<CraPublicTransparencyIndexEntity> findByTenantIdAndProductStatusOrderByProductNameAsc(UUID tenantId, String status);
    List<CraPublicTransparencyIndexEntity> findByProductStatusOrderByProductNameAsc(String status);
}
