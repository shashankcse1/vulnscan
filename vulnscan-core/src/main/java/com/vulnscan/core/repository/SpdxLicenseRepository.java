package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SpdxLicenseEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SpdxLicenseRepository extends JpaRepository<SpdxLicenseEntity, UUID> {
    Optional<SpdxLicenseEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<SpdxLicenseEntity> findByRemoteId(String remoteId);
    List<SpdxLicenseEntity> findAllByOrderByLicenseIdAsc();
    List<SpdxLicenseEntity> findByTenantIdOrderByLicenseIdAsc(UUID tenantId);
    long countByListId(UUID listId);
    long countByOsiApprovedTrue();
    long countBySource(String source);
}
