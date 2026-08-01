package com.vulnscan.core.repository;

import com.vulnscan.core.entity.RegistryProjectWebhookEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RegistryProjectWebhookRepository extends JpaRepository<RegistryProjectWebhookEntity, UUID> {
    List<RegistryProjectWebhookEntity> findByProjectIdOrderByCreatedAtDesc(UUID projectId);
    Optional<RegistryProjectWebhookEntity> findByIdAndProjectId(UUID id, UUID projectId);
    long countByProjectId(UUID projectId);
    long countByEnabledTrue();
}
