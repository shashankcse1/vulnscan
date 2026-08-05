package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SonarQgCatalogEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SonarQgCatalogRepository extends JpaRepository<SonarQgCatalogEntity, UUID> {
    Optional<SonarQgCatalogEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<SonarQgCatalogEntity> findByRemoteId(String remoteId);
    List<SonarQgCatalogEntity> findAllByOrderByNameAsc();
    List<SonarQgCatalogEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    List<SonarQgCatalogEntity> findByApplicationIdIsNotNull();
    long countByApplicationIdIsNotNull();
    long countBySource(String source);
}
