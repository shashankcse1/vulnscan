package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuLeadershipProofCapsuleSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuLeadershipProofCapsuleSyncRunRepository extends JpaRepository<EuLeadershipProofCapsuleSyncRunEntity, UUID> {
    List<EuLeadershipProofCapsuleSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuLeadershipProofCapsuleSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
