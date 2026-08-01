package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AutoPrConfigEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AutoPrConfigRepository extends JpaRepository<AutoPrConfigEntity, UUID> {
    Optional<AutoPrConfigEntity> findFirstByTenantId(UUID tenantId);
    Optional<AutoPrConfigEntity> findFirstByTenantIdIsNull();
    List<AutoPrConfigEntity> findByEnabledTrue();
}
