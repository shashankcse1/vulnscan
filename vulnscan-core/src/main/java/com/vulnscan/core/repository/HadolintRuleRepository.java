package com.vulnscan.core.repository;

import com.vulnscan.core.entity.HadolintRuleEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface HadolintRuleRepository extends JpaRepository<HadolintRuleEntity, UUID> {
    Optional<HadolintRuleEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<HadolintRuleEntity> findByRemoteId(String remoteId);
    List<HadolintRuleEntity> findAllByOrderByRuleIdAsc();
    List<HadolintRuleEntity> findByTenantIdOrderByRuleIdAsc(UUID tenantId);
    long countByConfigId(UUID configId);
    long countBySource(String source);
}
