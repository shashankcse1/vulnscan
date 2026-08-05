package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuvdAdvisoryCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EuvdAdvisoryCacheRepository extends JpaRepository<EuvdAdvisoryCacheEntity, UUID> {
    Optional<EuvdAdvisoryCacheEntity> findByVulnId(String vulnId);
    List<EuvdAdvisoryCacheEntity> findByAliasCve(String aliasCve);
    Optional<EuvdAdvisoryCacheEntity> findByAliasCveIgnoreCase(String aliasCve);
}
