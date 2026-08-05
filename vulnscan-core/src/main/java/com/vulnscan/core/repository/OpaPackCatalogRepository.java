package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OpaPackCatalogEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface OpaPackCatalogRepository extends JpaRepository<OpaPackCatalogEntity, UUID> {
    Optional<OpaPackCatalogEntity> findByTenantIdAndName(UUID tenantId, String name);
    Optional<OpaPackCatalogEntity> findByName(String name);
    List<OpaPackCatalogEntity> findAllByOrderByNameAsc();
    List<OpaPackCatalogEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    Optional<OpaPackCatalogEntity> findFirstByApplicationIdAndEnabledTrueOrderByUpdatedAtDesc(UUID applicationId);
    long countBySource(String source);
    long countByApplicationIdIsNotNull();
}
