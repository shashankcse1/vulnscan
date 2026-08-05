package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GhasSoRollupSnapshotEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface GhasSoRollupSnapshotRepository extends JpaRepository<GhasSoRollupSnapshotEntity, UUID> {
    List<GhasSoRollupSnapshotEntity> findTop200ByOrderByCapturedAtDesc();
    List<GhasSoRollupSnapshotEntity> findBySyncRunIdOrderByDimensionAscBucketAsc(UUID syncRunId);
}
