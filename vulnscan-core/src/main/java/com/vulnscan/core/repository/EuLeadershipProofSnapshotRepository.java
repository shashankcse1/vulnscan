package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuLeadershipProofSnapshotEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuLeadershipProofSnapshotRepository extends JpaRepository<EuLeadershipProofSnapshotEntity, UUID> {
    List<EuLeadershipProofSnapshotEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuLeadershipProofSnapshotEntity> findAllByOrderByCreatedAtDesc();
}
