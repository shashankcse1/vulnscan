package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SemgrepRulesetBindingEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SemgrepRulesetBindingRepository extends JpaRepository<SemgrepRulesetBindingEntity, UUID> {
    List<SemgrepRulesetBindingEntity> findByApplicationIdOrderByPriorityAscCreatedAtAsc(UUID applicationId);
    void deleteByApplicationId(UUID applicationId);
}
