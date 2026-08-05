package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SonarQgRefObservationEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SonarQgRefObservationRepository extends JpaRepository<SonarQgRefObservationEntity, UUID> {
    List<SonarQgRefObservationEntity> findAllByOrderByCreatedAtDesc();
    List<SonarQgRefObservationEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<SonarQgRefObservationEntity> findByBindingIdOrderByCreatedAtDesc(UUID bindingId);
    long countByStatus(String status);
    long countByRefType(String refType);
}
