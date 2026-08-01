package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EngagementTestEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EngagementTestRepository extends JpaRepository<EngagementTestEntity, UUID> {
    List<EngagementTestEntity> findByEngagementIdOrderByCreatedAtDesc(UUID engagementId);
}
