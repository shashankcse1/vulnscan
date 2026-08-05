package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TrivyDbAdvisoryEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TrivyDbAdvisoryRepository extends JpaRepository<TrivyDbAdvisoryEntity, UUID> {
    Optional<TrivyDbAdvisoryEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<TrivyDbAdvisoryEntity> findByRemoteId(String remoteId);
    List<TrivyDbAdvisoryEntity> findAllByOrderByVulnIdAsc();
    List<TrivyDbAdvisoryEntity> findByTenantIdOrderByVulnIdAsc(UUID tenantId);
    long countByMirrorId(UUID mirrorId);
    long countBySource(String source);
}
