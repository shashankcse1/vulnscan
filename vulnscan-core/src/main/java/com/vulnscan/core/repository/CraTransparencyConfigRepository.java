package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraTransparencyConfigEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CraTransparencyConfigRepository extends JpaRepository<CraTransparencyConfigEntity, UUID> {
    Optional<CraTransparencyConfigEntity> findByTenantId(UUID tenantId);
    List<CraTransparencyConfigEntity> findAllByOrderByUpdatedAtDesc();
}
