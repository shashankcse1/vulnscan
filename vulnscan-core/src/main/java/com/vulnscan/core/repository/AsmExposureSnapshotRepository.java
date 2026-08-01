package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AsmExposureSnapshotEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface AsmExposureSnapshotRepository extends JpaRepository<AsmExposureSnapshotEntity, UUID> {
    List<AsmExposureSnapshotEntity> findByCapturedAtAfterOrderByCapturedAtDesc(Instant since);
    List<AsmExposureSnapshotEntity> findByTenantIdAndCapturedAtAfterOrderByCapturedAtDesc(UUID tenantId, Instant since);
    List<AsmExposureSnapshotEntity> findByBatchId(UUID batchId);

    /** Wave 23 — retention prune. */
    long deleteByCapturedAtBefore(Instant cutoff);
}
