package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraDocEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CraDocRepository extends JpaRepository<CraDocEntity, UUID> {
    List<CraDocEntity> findAllByOrderByCreatedAtDesc();
    List<CraDocEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    Optional<CraDocEntity> findByTenantIdAndProductId(UUID tenantId, UUID productId);
    Optional<CraDocEntity> findByTenantIdAndProductRemoteId(UUID tenantId, String productRemoteId);
    Optional<CraDocEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    long countByStatus(String status);
}
