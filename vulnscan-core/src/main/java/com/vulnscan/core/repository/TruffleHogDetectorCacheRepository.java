package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TruffleHogDetectorCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TruffleHogDetectorCacheRepository extends JpaRepository<TruffleHogDetectorCacheEntity, UUID> {
    Optional<TruffleHogDetectorCacheEntity> findByDetectorIdAndIncludeFilter(String ruleId, String pathFilter);
    List<TruffleHogDetectorCacheEntity> findByDetectorId(String ruleId);
}
