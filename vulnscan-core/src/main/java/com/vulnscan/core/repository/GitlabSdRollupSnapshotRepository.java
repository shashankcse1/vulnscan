package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GitlabSdRollupSnapshotEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface GitlabSdRollupSnapshotRepository extends JpaRepository<GitlabSdRollupSnapshotEntity, UUID> {
    List<GitlabSdRollupSnapshotEntity> findTop200ByOrderByCapturedAtDesc();
    List<GitlabSdRollupSnapshotEntity> findBySyncRunIdOrderByDimensionAscBucketAsc(UUID syncRunId);
}
