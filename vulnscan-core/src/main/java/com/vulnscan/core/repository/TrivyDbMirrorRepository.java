package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TrivyDbMirrorEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TrivyDbMirrorRepository extends JpaRepository<TrivyDbMirrorEntity, UUID> {
    Optional<TrivyDbMirrorEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<TrivyDbMirrorEntity> findByRemoteId(String remoteId);
    List<TrivyDbMirrorEntity> findAllByOrderByNameAsc();
    List<TrivyDbMirrorEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
