package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ChainguardCatalogEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ChainguardCatalogRepository extends JpaRepository<ChainguardCatalogEntity, UUID> {
    Optional<ChainguardCatalogEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<ChainguardCatalogEntity> findByRemoteId(String remoteId);
    List<ChainguardCatalogEntity> findAllByOrderByNameAsc();
    List<ChainguardCatalogEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
