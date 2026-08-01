package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DtSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface DtSyncRunRepository extends JpaRepository<DtSyncRunEntity, UUID> {
    List<DtSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
