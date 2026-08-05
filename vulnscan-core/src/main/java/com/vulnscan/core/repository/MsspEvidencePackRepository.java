package com.vulnscan.core.repository;

import com.vulnscan.core.entity.MsspEvidencePackEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface MsspEvidencePackRepository extends JpaRepository<MsspEvidencePackEntity, UUID> {
    List<MsspEvidencePackEntity> findAllByOrderByGeneratedAtDescCreatedAtDesc();
    List<MsspEvidencePackEntity> findByCustomerIdOrderByGeneratedAtDesc(UUID customerId);
    long countByStatus(String status);
}
