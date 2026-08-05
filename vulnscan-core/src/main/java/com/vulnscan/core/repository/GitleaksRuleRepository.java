package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GitleaksRuleEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface GitleaksRuleRepository extends JpaRepository<GitleaksRuleEntity, UUID> {
    Optional<GitleaksRuleEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<GitleaksRuleEntity> findByRemoteId(String remoteId);
    List<GitleaksRuleEntity> findAllByOrderByRuleIdAsc();
    List<GitleaksRuleEntity> findByTenantIdOrderByRuleIdAsc(UUID tenantId);
    long countByConfigId(UUID configId);
    long countBySource(String source);
}
