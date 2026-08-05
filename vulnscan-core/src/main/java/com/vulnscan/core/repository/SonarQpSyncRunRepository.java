package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SonarQpSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SonarQpSyncRunRepository extends JpaRepository<SonarQpSyncRunEntity, UUID> {
    List<SonarQpSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
