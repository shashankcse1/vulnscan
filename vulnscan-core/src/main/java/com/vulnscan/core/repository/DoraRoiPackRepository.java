package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DoraRoiPackEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface DoraRoiPackRepository extends JpaRepository<DoraRoiPackEntity, UUID> {
    List<DoraRoiPackEntity> findAllByOrderByGeneratedAtDescCreatedAtDesc();
    List<DoraRoiPackEntity> findByTenantIdOrderByGeneratedAtDescCreatedAtDesc(UUID tenantId);
}
