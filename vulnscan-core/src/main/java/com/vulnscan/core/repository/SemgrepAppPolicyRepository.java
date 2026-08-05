package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SemgrepAppPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SemgrepAppPolicyRepository extends JpaRepository<SemgrepAppPolicyEntity, UUID> {
    Optional<SemgrepAppPolicyEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<SemgrepAppPolicyEntity> findByRemoteId(String remoteId);
    List<SemgrepAppPolicyEntity> findAllByOrderByNameAsc();
    List<SemgrepAppPolicyEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    List<SemgrepAppPolicyEntity> findByProjectCatalogIdOrderByNameAsc(UUID projectCatalogId);
    long countByLocalRulesetIdIsNotNull();
    long countBySource(String source);
}
