package com.vulnscan.core.repository;

import com.vulnscan.core.entity.WazuhRuleCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface WazuhRuleCacheRepository extends JpaRepository<WazuhRuleCacheEntity, UUID> {
    Optional<WazuhRuleCacheEntity> findByRuleIdAndMitre(String ruleId, String mitre);
    List<WazuhRuleCacheEntity> findByRuleId(String ruleId);
}
