package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CvdSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CvdSyncRunEntityRepository extends JpaRepository<CvdSyncRunEntity, UUID> {
    List<CvdSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<CvdSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
