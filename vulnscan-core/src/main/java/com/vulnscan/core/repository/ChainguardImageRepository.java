package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ChainguardImageEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ChainguardImageRepository extends JpaRepository<ChainguardImageEntity, UUID> {
    Optional<ChainguardImageEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<ChainguardImageEntity> findByRemoteId(String remoteId);
    List<ChainguardImageEntity> findAllByOrderByImageRefAsc();
    List<ChainguardImageEntity> findByTenantIdOrderByImageRefAsc(UUID tenantId);
    long countByCatalogId(UUID configId);
    long countBySource(String source);
}
