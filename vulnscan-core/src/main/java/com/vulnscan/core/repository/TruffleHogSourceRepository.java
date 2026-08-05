package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TruffleHogSourceEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TruffleHogSourceRepository extends JpaRepository<TruffleHogSourceEntity, UUID> {
    Optional<TruffleHogSourceEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<TruffleHogSourceEntity> findByRemoteId(String remoteId);
    List<TruffleHogSourceEntity> findAllByOrderByNameAsc();
    List<TruffleHogSourceEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
