package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SlaPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface SlaPolicyRepository extends JpaRepository<SlaPolicyEntity, UUID> {
    Optional<SlaPolicyEntity> findFirstByTenantId(UUID tenantId);
    Optional<SlaPolicyEntity> findFirstByTenantIdIsNull();
}
