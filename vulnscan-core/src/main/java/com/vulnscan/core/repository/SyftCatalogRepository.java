package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SyftCatalogEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SyftCatalogRepository extends JpaRepository<SyftCatalogEntity, UUID> {
    Optional<SyftCatalogEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<SyftCatalogEntity> findByRemoteId(String remoteId);
    List<SyftCatalogEntity> findAllByOrderByNameAsc();
    List<SyftCatalogEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
