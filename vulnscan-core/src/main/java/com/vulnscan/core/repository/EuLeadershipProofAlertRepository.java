package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuLeadershipProofAlertEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuLeadershipProofAlertRepository extends JpaRepository<EuLeadershipProofAlertEntity, UUID> {
    List<EuLeadershipProofAlertEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuLeadershipProofAlertEntity> findAllByOrderByCreatedAtDesc();
    List<EuLeadershipProofAlertEntity> findByTenantIdAndStatusOrderByCreatedAtDesc(UUID tenantId, String status);
}
