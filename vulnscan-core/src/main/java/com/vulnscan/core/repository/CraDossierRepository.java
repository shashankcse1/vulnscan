package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraDossierEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CraDossierRepository extends JpaRepository<CraDossierEntity, UUID> {
    List<CraDossierEntity> findAllByOrderByCreatedAtDesc();
    List<CraDossierEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<CraDossierEntity> findByProductIdOrderByCreatedAtDesc(UUID productId);
    Optional<CraDossierEntity> findByTenantIdAndProductId(UUID tenantId, UUID productId);
    Optional<CraDossierEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    long countByStatus(String status);
}
