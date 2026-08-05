package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GrypeDbCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface GrypeDbCacheRepository extends JpaRepository<GrypeDbCacheEntity, UUID> {
    Optional<GrypeDbCacheEntity> findByVulnIdAndPackageName(String vulnId, String packageName);
    List<GrypeDbCacheEntity> findByVulnId(String vulnId);
    long countByEcosystem(String ecosystem);
}
