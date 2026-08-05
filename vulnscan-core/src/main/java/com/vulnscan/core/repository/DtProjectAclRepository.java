package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DtProjectAclEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface DtProjectAclRepository extends JpaRepository<DtProjectAclEntity, UUID> {
    List<DtProjectAclEntity> findByProjectCatalogIdOrderByCreatedAtAsc(UUID projectCatalogId);
    List<DtProjectAclEntity> findByTeamIdOrderByCreatedAtAsc(UUID teamId);
    Optional<DtProjectAclEntity> findByTenantIdAndProjectCatalogIdAndTeamId(
            UUID tenantId, UUID projectCatalogId, UUID teamId);
    Optional<DtProjectAclEntity> findByProjectCatalogIdAndTeamId(UUID projectCatalogId, UUID teamId);
    long countByProjectCatalogId(UUID projectCatalogId);
    List<DtProjectAclEntity> findAllByOrderByCreatedAtAsc();
}
