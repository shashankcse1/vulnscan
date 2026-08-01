package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EngagementEndpointFindingEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EngagementEndpointFindingRepository extends JpaRepository<EngagementEndpointFindingEntity, UUID> {
    List<EngagementEndpointFindingEntity> findByEndpointIdOrderByCreatedAtDesc(UUID endpointId);
    List<EngagementEndpointFindingEntity> findByEngagementIdOrderByCreatedAtDesc(UUID engagementId);
    Optional<EngagementEndpointFindingEntity> findByEndpointIdAndFindingId(UUID endpointId, UUID findingId);
    long countByEndpointId(UUID endpointId);
    long countByEngagementId(UUID engagementId);
    void deleteByEndpointIdAndFindingId(UUID endpointId, UUID findingId);
}
