package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GrypeDbMirrorEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface GrypeDbMirrorRepository extends JpaRepository<GrypeDbMirrorEntity, UUID> {
    Optional<GrypeDbMirrorEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<GrypeDbMirrorEntity> findByRemoteId(String remoteId);
    List<GrypeDbMirrorEntity> findAllByOrderByNameAsc();
    List<GrypeDbMirrorEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
