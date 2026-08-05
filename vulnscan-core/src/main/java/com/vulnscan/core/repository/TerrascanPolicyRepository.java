package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TerrascanPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TerrascanPolicyRepository extends JpaRepository<TerrascanPolicyEntity, UUID> {
    Optional<TerrascanPolicyEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<TerrascanPolicyEntity> findByRemoteId(String remoteId);
    List<TerrascanPolicyEntity> findAllByOrderByPolicyIdAsc();
    List<TerrascanPolicyEntity> findByTenantIdOrderByPolicyIdAsc(UUID tenantId);
    long countByPackId(UUID packId);
    long countBySource(String source);
}
