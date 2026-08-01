package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SbomEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SbomRepository extends JpaRepository<SbomEntity, UUID> {
    Optional<SbomEntity> findFirstByScanJobIdOrderByCreatedAtDesc(UUID scanJobId);
    List<SbomEntity> findByTarget(String target);
    List<SbomEntity> findByApplicationId(UUID applicationId);
}
