package com.vulnscan.core.repository;

import com.vulnscan.core.entity.MsspEuScorecardCapsuleSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface MsspEuScorecardCapsuleSyncRunRepository extends JpaRepository<MsspEuScorecardCapsuleSyncRunEntity, UUID> {
    List<MsspEuScorecardCapsuleSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<MsspEuScorecardCapsuleSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
