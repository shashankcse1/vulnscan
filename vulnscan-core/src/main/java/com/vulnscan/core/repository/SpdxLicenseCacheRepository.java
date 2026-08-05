package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SpdxLicenseCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface SpdxLicenseCacheRepository extends JpaRepository<SpdxLicenseCacheEntity, UUID> {
    Optional<SpdxLicenseCacheEntity> findByLicenseId(String licenseId);
    long countByOsiApprovedTrue();
    long countByDeprecatedTrue();
}
