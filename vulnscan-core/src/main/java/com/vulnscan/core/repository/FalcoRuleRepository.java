package com.vulnscan.core.repository;

import com.vulnscan.core.entity.FalcoRuleEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface FalcoRuleRepository extends JpaRepository<FalcoRuleEntity, UUID> {
    Optional<FalcoRuleEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<FalcoRuleEntity> findByRemoteId(String remoteId);
    List<FalcoRuleEntity> findAllByOrderByRuleIdAsc();
    List<FalcoRuleEntity> findByTenantIdOrderByRuleIdAsc(UUID tenantId);
    long countByPackId(UUID configId);
    long countBySource(String source);
}
