package com.vulnscan.core.repository;

import com.vulnscan.core.entity.Nis2SyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface Nis2SyncRunEntityRepository extends JpaRepository<Nis2SyncRunEntity, UUID> {
    List<Nis2SyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<Nis2SyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
