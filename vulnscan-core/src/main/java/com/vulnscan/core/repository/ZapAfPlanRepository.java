package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ZapAfPlanEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ZapAfPlanRepository extends JpaRepository<ZapAfPlanEntity, UUID> {
    Optional<ZapAfPlanEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<ZapAfPlanEntity> findByRemoteId(String remoteId);
    List<ZapAfPlanEntity> findAllByOrderByNameAsc();
    List<ZapAfPlanEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countByApplicationIdIsNotNull();
    long countByLocalPolicyIdIsNotNull();
    long countBySource(String source);
}
