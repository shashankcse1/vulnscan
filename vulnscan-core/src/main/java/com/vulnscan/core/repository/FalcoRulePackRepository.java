package com.vulnscan.core.repository;

import com.vulnscan.core.entity.FalcoRulePackEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface FalcoRulePackRepository extends JpaRepository<FalcoRulePackEntity, UUID> {
    Optional<FalcoRulePackEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<FalcoRulePackEntity> findByRemoteId(String remoteId);
    List<FalcoRulePackEntity> findAllByOrderByNameAsc();
    List<FalcoRulePackEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
