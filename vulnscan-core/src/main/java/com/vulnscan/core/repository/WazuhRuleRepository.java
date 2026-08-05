package com.vulnscan.core.repository;

import com.vulnscan.core.entity.WazuhRuleEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface WazuhRuleRepository extends JpaRepository<WazuhRuleEntity, UUID> {
    Optional<WazuhRuleEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<WazuhRuleEntity> findByRemoteId(String remoteId);
    List<WazuhRuleEntity> findAllByOrderByRuleIdAsc();
    List<WazuhRuleEntity> findByTenantIdOrderByRuleIdAsc(UUID tenantId);
    long countByPackId(UUID configId);
    long countBySource(String source);
}
