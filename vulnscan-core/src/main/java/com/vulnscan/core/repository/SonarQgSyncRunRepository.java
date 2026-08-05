package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SonarQgSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SonarQgSyncRunRepository extends JpaRepository<SonarQgSyncRunEntity, UUID> {
    List<SonarQgSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
