package com.vulnscan.core.repository;

import com.vulnscan.core.entity.RegistryReplicationRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface RegistryReplicationRunRepository extends JpaRepository<RegistryReplicationRunEntity, UUID> {
    List<RegistryReplicationRunEntity> findTop20ByPolicyIdOrderByStartedAtDesc(UUID policyId);
}
