package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KicsSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface KicsSyncRunRepository extends JpaRepository<KicsSyncRunEntity, UUID> {
    List<KicsSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<KicsSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
