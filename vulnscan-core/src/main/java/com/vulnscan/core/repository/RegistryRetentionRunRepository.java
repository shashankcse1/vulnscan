package com.vulnscan.core.repository;

import com.vulnscan.core.entity.RegistryRetentionRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface RegistryRetentionRunRepository extends JpaRepository<RegistryRetentionRunEntity, UUID> {
    List<RegistryRetentionRunEntity> findByProjectIdOrderByCreatedAtDesc(UUID projectId);
    List<RegistryRetentionRunEntity> findAllByOrderByCreatedAtDesc();
}
