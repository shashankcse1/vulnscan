package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GrypeDbAdvisoryEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface GrypeDbAdvisoryRepository extends JpaRepository<GrypeDbAdvisoryEntity, UUID> {
    Optional<GrypeDbAdvisoryEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<GrypeDbAdvisoryEntity> findByRemoteId(String remoteId);
    List<GrypeDbAdvisoryEntity> findAllByOrderByVulnIdAsc();
    List<GrypeDbAdvisoryEntity> findByTenantIdOrderByVulnIdAsc(UUID tenantId);
    long countByMirrorId(UUID mirrorId);
    long countBySource(String source);
}
