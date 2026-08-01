package com.vulnscan.core.repository;

import com.vulnscan.core.entity.QualityProfileActivationEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface QualityProfileActivationRepository extends JpaRepository<QualityProfileActivationEntity, UUID> {
    List<QualityProfileActivationEntity> findByProfileIdOrderByRuleKeyAsc(UUID profileId);
    Optional<QualityProfileActivationEntity> findByProfileIdAndRuleKey(UUID profileId, String ruleKey);
    void deleteByProfileId(UUID profileId);
}
