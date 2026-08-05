package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SemgrepRulesetEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SemgrepRulesetRepository extends JpaRepository<SemgrepRulesetEntity, UUID> {
    List<SemgrepRulesetEntity> findByTenantIdIsNullOrderByNameAsc();
    List<SemgrepRulesetEntity> findByTenantIdOrTenantIdIsNullOrderByNameAsc(UUID tenantId);
    List<SemgrepRulesetEntity> findByEnabledTrueOrderByNameAsc();
    Optional<SemgrepRulesetEntity> findByTenantIdIsNullAndNameIgnoreCase(String name);
    Optional<SemgrepRulesetEntity> findByExternalId(String externalId);
    Optional<SemgrepRulesetEntity> findByTenantIdAndExternalId(UUID tenantId, String externalId);
    long countByBundledTrue();
}
