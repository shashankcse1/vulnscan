package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CheckovCloudPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CheckovCloudPolicyRepository extends JpaRepository<CheckovCloudPolicyEntity, UUID> {
    Optional<CheckovCloudPolicyEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<CheckovCloudPolicyEntity> findByRemoteId(String remoteId);
    List<CheckovCloudPolicyEntity> findAllByOrderByNameAsc();
    List<CheckovCloudPolicyEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    List<CheckovCloudPolicyEntity> findByPackIdOrderByNameAsc(UUID packId);
    long countBySource(String source);
}
