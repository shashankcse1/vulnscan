package com.vulnscan.core.repository;

import com.vulnscan.core.entity.FalcoRuleCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface FalcoRuleCacheRepository extends JpaRepository<FalcoRuleCacheEntity, UUID> {
    Optional<FalcoRuleCacheEntity> findByRuleIdAndMitre(String ruleId, String mitre);
    List<FalcoRuleCacheEntity> findByRuleId(String ruleId);
}
