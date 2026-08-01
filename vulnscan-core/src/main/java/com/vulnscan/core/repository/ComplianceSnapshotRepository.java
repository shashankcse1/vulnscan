package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ComplianceSnapshotEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface ComplianceSnapshotRepository extends JpaRepository<ComplianceSnapshotEntity, UUID> {
    List<ComplianceSnapshotEntity> findTop200ByOrderByCapturedAtDesc();
    List<ComplianceSnapshotEntity> findByPackIdOrderByCapturedAtDesc(String packId);
}
