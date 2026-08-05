package com.vulnscan.core.repository;

import com.vulnscan.core.entity.MsspEuScorecardSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface MsspEuScorecardSyncRunRepository extends JpaRepository<MsspEuScorecardSyncRunEntity, UUID> {
    List<MsspEuScorecardSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
