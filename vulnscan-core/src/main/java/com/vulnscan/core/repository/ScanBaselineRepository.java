package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ScanBaselineEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface ScanBaselineRepository extends JpaRepository<ScanBaselineEntity, UUID> {
    List<ScanBaselineEntity> findByApplicationIdOrderByCreatedAtDesc(UUID applicationId);
}
