package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TerrascanPolicyPackEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TerrascanPolicyPackRepository extends JpaRepository<TerrascanPolicyPackEntity, UUID> {
    Optional<TerrascanPolicyPackEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<TerrascanPolicyPackEntity> findByRemoteId(String remoteId);
    List<TerrascanPolicyPackEntity> findAllByOrderByNameAsc();
    List<TerrascanPolicyPackEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
