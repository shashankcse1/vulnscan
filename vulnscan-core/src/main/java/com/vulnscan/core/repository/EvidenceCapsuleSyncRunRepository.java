package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EvidenceCapsuleSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EvidenceCapsuleSyncRunRepository extends JpaRepository<EvidenceCapsuleSyncRunEntity, UUID> {
    List<EvidenceCapsuleSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EvidenceCapsuleSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
