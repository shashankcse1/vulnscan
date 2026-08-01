package com.vulnscan.core.repository;

import com.vulnscan.core.entity.RegistryGcRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface RegistryGcRunRepository extends JpaRepository<RegistryGcRunEntity, UUID> {
    List<RegistryGcRunEntity> findTop20ByProjectIdOrderByStartedAtDesc(UUID projectId);
}
