package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OpenVexSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface OpenVexSyncRunRepository extends JpaRepository<OpenVexSyncRunEntity, UUID> {
    List<OpenVexSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<OpenVexSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
