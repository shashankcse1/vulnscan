package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CheckovCloudPackEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CheckovCloudPackRepository extends JpaRepository<CheckovCloudPackEntity, UUID> {
    Optional<CheckovCloudPackEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<CheckovCloudPackEntity> findByRemoteId(String remoteId);
    List<CheckovCloudPackEntity> findAllByOrderByNameAsc();
    List<CheckovCloudPackEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countByApplicationIdIsNotNull();
    long countByLocalRulesetIdIsNotNull();
    long countBySource(String source);
}
