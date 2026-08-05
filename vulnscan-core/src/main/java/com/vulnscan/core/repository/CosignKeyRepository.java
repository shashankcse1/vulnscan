package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CosignKeyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CosignKeyRepository extends JpaRepository<CosignKeyEntity, UUID> {
    Optional<CosignKeyEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<CosignKeyEntity> findByRemoteId(String remoteId);
    List<CosignKeyEntity> findAllByOrderByKeyIdAsc();
    List<CosignKeyEntity> findByTenantIdOrderByKeyIdAsc(UUID tenantId);
    long countByPolicyId(UUID configId);
    long countBySource(String source);
}
