package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CosignTrustPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CosignTrustPolicyRepository extends JpaRepository<CosignTrustPolicyEntity, UUID> {
    Optional<CosignTrustPolicyEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<CosignTrustPolicyEntity> findByRemoteId(String remoteId);
    List<CosignTrustPolicyEntity> findAllByOrderByNameAsc();
    List<CosignTrustPolicyEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
