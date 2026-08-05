package com.vulnscan.core.repository;

import com.vulnscan.core.entity.IacRulesetEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface IacRulesetRepository extends JpaRepository<IacRulesetEntity, UUID> {
    List<IacRulesetEntity> findByTenantIdIsNullOrderByNameAsc();
    List<IacRulesetEntity> findByTenantIdOrTenantIdIsNullOrderByNameAsc(UUID tenantId);
    List<IacRulesetEntity> findByEnabledTrueOrderByNameAsc();
    Optional<IacRulesetEntity> findByTenantIdIsNullAndNameIgnoreCase(String name);
    Optional<IacRulesetEntity> findByExternalId(String externalId);
    Optional<IacRulesetEntity> findByTenantIdAndExternalId(UUID tenantId, String externalId);
    long countByBundledTrue();
    long countBySource(String source);
}
