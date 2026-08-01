package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EngagementChecklistItemEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EngagementChecklistItemRepository extends JpaRepository<EngagementChecklistItemEntity, UUID> {
    List<EngagementChecklistItemEntity> findByEngagementIdOrderBySortOrderAscCreatedAtAsc(UUID engagementId);
    long countByEngagementIdAndStatus(UUID engagementId, String status);
}
