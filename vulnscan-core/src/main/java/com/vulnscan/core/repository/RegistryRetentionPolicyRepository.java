package com.vulnscan.core.repository;

import com.vulnscan.core.entity.RegistryRetentionPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RegistryRetentionPolicyRepository extends JpaRepository<RegistryRetentionPolicyEntity, UUID> {
    Optional<RegistryRetentionPolicyEntity> findByProjectId(UUID projectId);
    List<RegistryRetentionPolicyEntity> findByEnabledTrue();
    long countByEnabledTrue();
}
