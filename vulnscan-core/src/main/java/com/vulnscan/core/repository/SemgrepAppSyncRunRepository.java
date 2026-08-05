package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SemgrepAppSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SemgrepAppSyncRunRepository extends JpaRepository<SemgrepAppSyncRunEntity, UUID> {
    List<SemgrepAppSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
