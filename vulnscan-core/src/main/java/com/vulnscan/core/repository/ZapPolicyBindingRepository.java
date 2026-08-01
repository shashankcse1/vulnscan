package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ZapPolicyBindingEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface ZapPolicyBindingRepository extends JpaRepository<ZapPolicyBindingEntity, UUID> {
    List<ZapPolicyBindingEntity> findByApplicationIdOrderByPriorityAscCreatedAtAsc(UUID applicationId);
    void deleteByApplicationId(UUID applicationId);
}
