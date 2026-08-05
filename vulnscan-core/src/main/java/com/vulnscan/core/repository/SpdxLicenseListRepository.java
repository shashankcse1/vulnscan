package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SpdxLicenseListEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SpdxLicenseListRepository extends JpaRepository<SpdxLicenseListEntity, UUID> {
    Optional<SpdxLicenseListEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<SpdxLicenseListEntity> findByRemoteId(String remoteId);
    List<SpdxLicenseListEntity> findAllByOrderByNameAsc();
    List<SpdxLicenseListEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
