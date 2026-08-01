package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OsvAdvisoryCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface OsvAdvisoryCacheRepository extends JpaRepository<OsvAdvisoryCacheEntity, UUID> {
    Optional<OsvAdvisoryCacheEntity> findByVulnId(String vulnId);
    List<OsvAdvisoryCacheEntity> findAllByOrderByFetchedAtDesc();
    List<OsvAdvisoryCacheEntity> findByExpiresAtBefore(Instant instant);
    long countByExpiresAtAfter(Instant instant);
}
