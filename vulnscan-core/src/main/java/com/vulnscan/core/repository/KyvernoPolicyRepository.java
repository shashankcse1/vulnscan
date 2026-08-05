package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KyvernoPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KyvernoPolicyRepository extends JpaRepository<KyvernoPolicyEntity, UUID> {
    Optional<KyvernoPolicyEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<KyvernoPolicyEntity> findByRemoteId(String remoteId);
    List<KyvernoPolicyEntity> findAllByOrderByPolicyNameAsc();
    List<KyvernoPolicyEntity> findByTenantIdOrderByPolicyNameAsc(UUID tenantId);
    long countByPackId(UUID configId);
    long countBySource(String source);
}
