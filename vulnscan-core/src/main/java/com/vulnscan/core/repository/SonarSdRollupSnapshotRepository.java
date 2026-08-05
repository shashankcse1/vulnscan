package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SonarSdRollupSnapshotEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SonarSdRollupSnapshotRepository extends JpaRepository<SonarSdRollupSnapshotEntity, UUID> {
    List<SonarSdRollupSnapshotEntity> findTop200ByOrderByCapturedAtDesc();
    List<SonarSdRollupSnapshotEntity> findBySyncRunIdOrderByDimensionAscBucketAsc(UUID syncRunId);
}
