package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GateEvaluationEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface GateEvaluationRepository extends JpaRepository<GateEvaluationEntity, UUID> {
    List<GateEvaluationEntity> findByApplicationIdOrderByCreatedAtDesc(UUID applicationId);
    List<GateEvaluationEntity> findByScanJobIdOrderByCreatedAtDesc(UUID scanJobId);
}
