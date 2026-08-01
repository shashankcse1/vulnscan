package com.vulnscan.core.repository;

import com.vulnscan.core.entity.RegistryProjectEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface RegistryProjectRepository extends JpaRepository<RegistryProjectEntity, UUID> {
    List<RegistryProjectEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);

    List<RegistryProjectEntity> findTop100ByOrderByCreatedAtDesc();
}
