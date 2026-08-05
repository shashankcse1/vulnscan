package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuQesHandoffPackEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuQesHandoffPackRepository extends JpaRepository<EuQesHandoffPackEntity, UUID> {
    List<EuQesHandoffPackEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuQesHandoffPackEntity> findAllByOrderByCreatedAtDesc();
}
