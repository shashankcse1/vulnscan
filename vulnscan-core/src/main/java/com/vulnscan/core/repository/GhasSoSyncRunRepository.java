package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GhasSoSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface GhasSoSyncRunRepository extends JpaRepository<GhasSoSyncRunEntity, UUID> {
    List<GhasSoSyncRunEntity> findTop50ByOrderByCreatedAtDesc();
}
