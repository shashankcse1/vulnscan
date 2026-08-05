package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SigstoreSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SigstoreSyncRunRepository extends JpaRepository<SigstoreSyncRunEntity, UUID> {
    List<SigstoreSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
