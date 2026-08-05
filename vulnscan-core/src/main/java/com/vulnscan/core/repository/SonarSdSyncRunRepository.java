package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SonarSdSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SonarSdSyncRunRepository extends JpaRepository<SonarSdSyncRunEntity, UUID> {
    List<SonarSdSyncRunEntity> findTop50ByOrderByCreatedAtDesc();
}
