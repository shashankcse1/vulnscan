package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EngagementEndpointEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EngagementEndpointRepository extends JpaRepository<EngagementEndpointEntity, UUID> {
    List<EngagementEndpointEntity> findByEngagementIdOrderByCreatedAtDesc(UUID engagementId);
}
