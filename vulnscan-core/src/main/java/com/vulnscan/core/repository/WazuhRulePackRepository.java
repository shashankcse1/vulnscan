package com.vulnscan.core.repository;

import com.vulnscan.core.entity.WazuhRulePackEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface WazuhRulePackRepository extends JpaRepository<WazuhRulePackEntity, UUID> {
    Optional<WazuhRulePackEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<WazuhRulePackEntity> findByRemoteId(String remoteId);
    List<WazuhRulePackEntity> findAllByOrderByNameAsc();
    List<WazuhRulePackEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
