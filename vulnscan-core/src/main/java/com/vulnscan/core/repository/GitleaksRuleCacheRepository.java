package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GitleaksRuleCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface GitleaksRuleCacheRepository extends JpaRepository<GitleaksRuleCacheEntity, UUID> {
    Optional<GitleaksRuleCacheEntity> findByRuleIdAndPathFilter(String ruleId, String pathFilter);
    List<GitleaksRuleCacheEntity> findByRuleId(String ruleId);
}
