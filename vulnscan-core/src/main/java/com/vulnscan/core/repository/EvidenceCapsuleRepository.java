package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EvidenceCapsuleEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EvidenceCapsuleRepository extends JpaRepository<EvidenceCapsuleEntity, UUID> {
    List<EvidenceCapsuleEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EvidenceCapsuleEntity> findAllByOrderByCreatedAtDesc();
    Optional<EvidenceCapsuleEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    long countByTenantIdAndStatus(UUID tenantId, String status);
}
