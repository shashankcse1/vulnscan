package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ThreatIntelCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface ThreatIntelCacheRepository extends JpaRepository<ThreatIntelCacheEntity, UUID> {
    Optional<ThreatIntelCacheEntity> findByCveId(String cveId);
    long countByKevTrue();
}
