package com.vulnscan.core.repository;

import com.vulnscan.core.entity.LicenseGraphEdgeEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface LicenseGraphEdgeRepository extends JpaRepository<LicenseGraphEdgeEntity, UUID> {
    List<LicenseGraphEdgeEntity> findByTenantId(UUID tenantId);
    List<LicenseGraphEdgeEntity> findByFromNodeId(UUID fromNodeId);
    List<LicenseGraphEdgeEntity> findByToNodeId(UUID toNodeId);
    Optional<LicenseGraphEdgeEntity> findByTenantIdAndFromNodeIdAndToNodeIdAndRelation(
            UUID tenantId, UUID fromNodeId, UUID toNodeId, String relation);
    long countByRelation(String relation);
    void deleteByTenantId(UUID tenantId);
}
