package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EngagementTestFindingEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EngagementTestFindingRepository extends JpaRepository<EngagementTestFindingEntity, UUID> {
    List<EngagementTestFindingEntity> findByTestIdOrderByCreatedAtDesc(UUID testId);
    List<EngagementTestFindingEntity> findByEngagementIdOrderByCreatedAtDesc(UUID engagementId);
    Optional<EngagementTestFindingEntity> findByTestIdAndFindingId(UUID testId, UUID findingId);
    long countByTestId(UUID testId);
    long countByEngagementId(UUID engagementId);
    void deleteByTestIdAndFindingId(UUID testId, UUID findingId);
}
