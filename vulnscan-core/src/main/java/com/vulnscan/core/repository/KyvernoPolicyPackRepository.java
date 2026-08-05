package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KyvernoPolicyPackEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KyvernoPolicyPackRepository extends JpaRepository<KyvernoPolicyPackEntity, UUID> {
    Optional<KyvernoPolicyPackEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<KyvernoPolicyPackEntity> findByRemoteId(String remoteId);
    List<KyvernoPolicyPackEntity> findAllByOrderByNameAsc();
    List<KyvernoPolicyPackEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
