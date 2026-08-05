package com.vulnscan.core.repository;

import com.vulnscan.core.entity.RegistryRobotEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RegistryRobotRepository extends JpaRepository<RegistryRobotEntity, UUID> {
    List<RegistryRobotEntity> findByProjectIdOrderByCreatedAtDesc(UUID projectId);
    Optional<RegistryRobotEntity> findByTokenHashAndRevokedAtIsNull(String tokenHash);
    Optional<RegistryRobotEntity> findByExternalId(String externalId);
    Optional<RegistryRobotEntity> findByProjectIdAndName(UUID projectId, String name);
}
