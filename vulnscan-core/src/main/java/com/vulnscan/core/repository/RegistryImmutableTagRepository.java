package com.vulnscan.core.repository;

import com.vulnscan.core.entity.RegistryImmutableTagEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RegistryImmutableTagRepository extends JpaRepository<RegistryImmutableTagEntity, UUID> {
    List<RegistryImmutableTagEntity> findByProjectIdOrderByCreatedAtDesc(UUID projectId);
    Optional<RegistryImmutableTagEntity> findByProjectIdAndTagPattern(UUID projectId, String tagPattern);
    Optional<RegistryImmutableTagEntity> findByIdAndProjectId(UUID id, UUID projectId);
    long countByProjectIdAndEnabledTrue(UUID projectId);
}
