package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuLeadershipProofAlertSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuLeadershipProofAlertSyncRunRepository extends JpaRepository<EuLeadershipProofAlertSyncRunEntity, UUID> {
    List<EuLeadershipProofAlertSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuLeadershipProofAlertSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
