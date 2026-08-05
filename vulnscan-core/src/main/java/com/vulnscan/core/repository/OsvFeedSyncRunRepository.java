package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OsvFeedSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface OsvFeedSyncRunRepository extends JpaRepository<OsvFeedSyncRunEntity, UUID> {
    List<OsvFeedSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<OsvFeedSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
