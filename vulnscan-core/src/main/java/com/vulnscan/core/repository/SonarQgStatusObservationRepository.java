package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SonarQgStatusObservationEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SonarQgStatusObservationRepository extends JpaRepository<SonarQgStatusObservationEntity, UUID> {
    List<SonarQgStatusObservationEntity> findAllByOrderByCreatedAtDesc();
    List<SonarQgStatusObservationEntity> findByApplicationIdOrderByCreatedAtDesc(UUID applicationId);
    List<SonarQgStatusObservationEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
