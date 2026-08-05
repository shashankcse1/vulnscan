package com.vulnscan.core.repository;

import com.vulnscan.core.entity.RegistryReplicationPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RegistryReplicationPolicyRepository extends JpaRepository<RegistryReplicationPolicyEntity, UUID> {
    List<RegistryReplicationPolicyEntity> findByProjectIdOrderByCreatedAtDesc(UUID projectId);
    Optional<RegistryReplicationPolicyEntity> findByExternalId(String externalId);
    Optional<RegistryReplicationPolicyEntity> findByProjectIdAndName(UUID projectId, String name);
}
