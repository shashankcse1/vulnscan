package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuSlaBoardSnapshotEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuSlaBoardSnapshotRepository extends JpaRepository<EuSlaBoardSnapshotEntity, UUID> {
    List<EuSlaBoardSnapshotEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuSlaBoardSnapshotEntity> findAllByOrderByCreatedAtDesc();
}
