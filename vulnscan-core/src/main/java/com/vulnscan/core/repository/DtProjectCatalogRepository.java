package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DtProjectCatalogEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface DtProjectCatalogRepository extends JpaRepository<DtProjectCatalogEntity, UUID> {
    Optional<DtProjectCatalogEntity> findByTenantIdAndDtProjectUuid(UUID tenantId, String dtProjectUuid);
    Optional<DtProjectCatalogEntity> findByDtProjectUuid(String dtProjectUuid);
    List<DtProjectCatalogEntity> findAllByOrderByNameAsc();
    List<DtProjectCatalogEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    List<DtProjectCatalogEntity> findByApplicationIdIsNotNull();
    long countByApplicationIdIsNotNull();
    long countBySource(String source);
}
