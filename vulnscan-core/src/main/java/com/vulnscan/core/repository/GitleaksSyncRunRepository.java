package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GitleaksSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface GitleaksSyncRunRepository extends JpaRepository<GitleaksSyncRunEntity, UUID> {
    List<GitleaksSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<GitleaksSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
