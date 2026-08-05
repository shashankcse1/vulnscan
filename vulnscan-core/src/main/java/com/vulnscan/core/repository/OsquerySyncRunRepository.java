package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OsquerySyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface OsquerySyncRunRepository extends JpaRepository<OsquerySyncRunEntity, UUID> {
    List<OsquerySyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<OsquerySyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
