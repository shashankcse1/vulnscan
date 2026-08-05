package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ZapPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ZapPolicyRepository extends JpaRepository<ZapPolicyEntity, UUID> {
    List<ZapPolicyEntity> findByTenantIdIsNullOrderByNameAsc();
    List<ZapPolicyEntity> findByTenantIdOrTenantIdIsNullOrderByNameAsc(UUID tenantId);
    Optional<ZapPolicyEntity> findByTenantIdIsNullAndNameIgnoreCase(String name);
    Optional<ZapPolicyEntity> findByExternalId(String externalId);
    Optional<ZapPolicyEntity> findByTenantIdAndExternalId(UUID tenantId, String externalId);
    long countByBundledTrue();
    long countBySource(String source);
}
