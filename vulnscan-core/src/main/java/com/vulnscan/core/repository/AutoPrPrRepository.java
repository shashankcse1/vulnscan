package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AutoPrPrEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface AutoPrPrRepository extends JpaRepository<AutoPrPrEntity, UUID> {
    List<AutoPrPrEntity> findAllByOrderByCreatedAtDesc();
    List<AutoPrPrEntity> findByStateOrderByCreatedAtDesc(String state);
    List<AutoPrPrEntity> findByRunIdOrderByCreatedAtDesc(UUID runId);
    List<AutoPrPrEntity> findByOwnerRepoIgnoreCaseOrderByCreatedAtDesc(String ownerRepo);
}
