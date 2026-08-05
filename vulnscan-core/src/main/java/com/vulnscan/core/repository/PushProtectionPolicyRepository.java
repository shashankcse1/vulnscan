package com.vulnscan.core.repository;

import com.vulnscan.core.entity.PushProtectionPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface PushProtectionPolicyRepository extends JpaRepository<PushProtectionPolicyEntity, UUID> {
    List<PushProtectionPolicyEntity> findAllByOrderByUpdatedAtDescCreatedAtDesc();
    List<PushProtectionPolicyEntity> findByTenantIdOrderByUpdatedAtDesc(UUID tenantId);
    Optional<PushProtectionPolicyEntity> findByTenantIdAndScopeAndOwnerOrg(
            UUID tenantId, String scope, String ownerOrg);
    Optional<PushProtectionPolicyEntity> findByScopeAndOwnerOrg(String scope, String ownerOrg);
    Optional<PushProtectionPolicyEntity> findByTenantIdAndScopeAndOwnerRepo(
            UUID tenantId, String scope, String ownerRepo);
    Optional<PushProtectionPolicyEntity> findByScopeAndOwnerRepo(String scope, String ownerRepo);
    Optional<PushProtectionPolicyEntity> findByTenantIdAndScopeAndApplicationId(
            UUID tenantId, String scope, UUID applicationId);
    Optional<PushProtectionPolicyEntity> findByScopeAndApplicationId(String scope, UUID applicationId);
    long countByEnabledTrue();
}
