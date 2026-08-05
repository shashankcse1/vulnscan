package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuReadinessTrendSnapshotEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuReadinessTrendSnapshotRepository extends JpaRepository<EuReadinessTrendSnapshotEntity, UUID> {
    List<EuReadinessTrendSnapshotEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuReadinessTrendSnapshotEntity> findAllByOrderByCreatedAtDesc();
}
