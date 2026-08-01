package com.vulnscan.core.repository;

import com.vulnscan.core.entity.LeadershipScorecardSnapshotEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface LeadershipScorecardSnapshotRepository
        extends JpaRepository<LeadershipScorecardSnapshotEntity, UUID> {

    List<LeadershipScorecardSnapshotEntity> findTop200ByOrderByCapturedAtDesc();

    List<LeadershipScorecardSnapshotEntity> findByTenantIdAndCapturedAtAfterOrderByCapturedAtAsc(
            UUID tenantId, Instant after);

    List<LeadershipScorecardSnapshotEntity> findByCapturedAtAfterOrderByCapturedAtAsc(Instant after);

    @Modifying
    @Transactional
    long deleteByCapturedAtBefore(Instant before);
}
