package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SyftPackageEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SyftPackageRepository extends JpaRepository<SyftPackageEntity, UUID> {
    Optional<SyftPackageEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<SyftPackageEntity> findByRemoteId(String remoteId);
    List<SyftPackageEntity> findAllByOrderByPackageIdAsc();
    List<SyftPackageEntity> findByTenantIdOrderByPackageIdAsc(UUID tenantId);
    long countByCatalogId(UUID configId);
    long countBySource(String source);
}
