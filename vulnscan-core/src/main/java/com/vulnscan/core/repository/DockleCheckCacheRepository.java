package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DockleCheckCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface DockleCheckCacheRepository extends JpaRepository<DockleCheckCacheEntity, UUID> {
    Optional<DockleCheckCacheEntity> findByCheckId(String checkId);
    List<DockleCheckCacheEntity> findByCheckIdAndSeverity(String checkId, String severity);
}
