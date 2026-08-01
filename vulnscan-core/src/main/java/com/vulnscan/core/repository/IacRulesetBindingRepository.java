package com.vulnscan.core.repository;

import com.vulnscan.core.entity.IacRulesetBindingEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface IacRulesetBindingRepository extends JpaRepository<IacRulesetBindingEntity, UUID> {
    List<IacRulesetBindingEntity> findByApplicationIdOrderByPriorityAscCreatedAtAsc(UUID applicationId);
    void deleteByApplicationId(UUID applicationId);
}
