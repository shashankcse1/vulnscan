package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DtTeamCatalogEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface DtTeamCatalogRepository extends JpaRepository<DtTeamCatalogEntity, UUID> {
    Optional<DtTeamCatalogEntity> findByTenantIdAndDtTeamUuid(UUID tenantId, String dtTeamUuid);
    Optional<DtTeamCatalogEntity> findByDtTeamUuid(String dtTeamUuid);
    List<DtTeamCatalogEntity> findAllByOrderByNameAsc();
    List<DtTeamCatalogEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countByLocalGroupIsNotNull();
    long countBySource(String source);
}
