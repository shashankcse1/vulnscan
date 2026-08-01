package com.vulnscan.core.repository;

import com.vulnscan.core.entity.LicenseGraphNodeEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface LicenseGraphNodeRepository extends JpaRepository<LicenseGraphNodeEntity, UUID> {
    Optional<LicenseGraphNodeEntity> findByTenantIdAndNodeKey(UUID tenantId, String nodeKey);
    Optional<LicenseGraphNodeEntity> findByNodeKey(String nodeKey);
    List<LicenseGraphNodeEntity> findByTenantIdOrderByUpdatedAtDesc(UUID tenantId);
    List<LicenseGraphNodeEntity> findAllByOrderByUpdatedAtDesc();
    List<LicenseGraphNodeEntity> findByNodeType(String nodeType);
    long countByNodeType(String nodeType);
    void deleteByTenantId(UUID tenantId);
}
