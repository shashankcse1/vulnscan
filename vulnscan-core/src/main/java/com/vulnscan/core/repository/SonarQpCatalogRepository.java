package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SonarQpCatalogEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SonarQpCatalogRepository extends JpaRepository<SonarQpCatalogEntity, UUID> {
    Optional<SonarQpCatalogEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<SonarQpCatalogEntity> findByRemoteId(String remoteId);
    List<SonarQpCatalogEntity> findAllByOrderByLanguageAscNameAsc();
    List<SonarQpCatalogEntity> findByTenantIdOrderByLanguageAscNameAsc(UUID tenantId);
    long countByLocalProfileIdIsNotNull();
    long countByApplicationIdIsNotNull();
    long countBySource(String source);
}
