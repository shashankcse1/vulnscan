package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TerrascanPolicyCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TerrascanPolicyCacheRepository extends JpaRepository<TerrascanPolicyCacheEntity, UUID> {
    Optional<TerrascanPolicyCacheEntity> findByPolicyIdAndCategory(String policyId, String category);
    List<TerrascanPolicyCacheEntity> findByPolicyId(String policyId);
    List<TerrascanPolicyCacheEntity> findByPolicyIdAndSeverity(String policyId, String severity);
}
