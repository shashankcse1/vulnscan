package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SyftPackageCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SyftPackageCacheRepository extends JpaRepository<SyftPackageCacheEntity, UUID> {
    Optional<SyftPackageCacheEntity> findByPackageIdAndPurl(String packageId, String purl);
    List<SyftPackageCacheEntity> findByPackageId(String packageId);
}
