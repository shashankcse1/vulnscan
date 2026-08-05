package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraSyncRunEntityRepository extends JpaRepository<CraSyncRunEntity, UUID> {
    List<CraSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<CraSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
