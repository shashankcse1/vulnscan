package com.vulnscan.core.repository;

import com.vulnscan.core.entity.NucleiTemplatesetEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface NucleiTemplatesetRepository extends JpaRepository<NucleiTemplatesetEntity, UUID> {
    List<NucleiTemplatesetEntity> findByTenantIdIsNullOrderByNameAsc();
    List<NucleiTemplatesetEntity> findByTenantIdOrTenantIdIsNullOrderByNameAsc(UUID tenantId);
    Optional<NucleiTemplatesetEntity> findByTenantIdIsNullAndNameIgnoreCase(String name);
    Optional<NucleiTemplatesetEntity> findByExternalId(String externalId);
    Optional<NucleiTemplatesetEntity> findByTenantIdAndExternalId(UUID tenantId, String externalId);
    long countByBundledTrue();
    long countBySource(String source);
}
