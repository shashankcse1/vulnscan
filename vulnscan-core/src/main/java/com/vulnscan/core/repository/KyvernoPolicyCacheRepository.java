package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KyvernoPolicyCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KyvernoPolicyCacheRepository extends JpaRepository<KyvernoPolicyCacheEntity, UUID> {
    Optional<KyvernoPolicyCacheEntity> findByPolicyNameAndKind(String policyName, String kind);
    List<KyvernoPolicyCacheEntity> findByPolicyName(String policyName);
}
