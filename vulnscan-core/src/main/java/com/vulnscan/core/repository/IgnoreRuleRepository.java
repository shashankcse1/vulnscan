package com.vulnscan.core.repository;

import com.vulnscan.core.entity.IgnoreRuleEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface IgnoreRuleRepository extends JpaRepository<IgnoreRuleEntity, UUID> {
    List<IgnoreRuleEntity> findByTenantIdOrTenantIdIsNullOrderByCreatedAtDesc(UUID tenantId);
    List<IgnoreRuleEntity> findByTenantIdIsNullOrderByCreatedAtDesc();
}
