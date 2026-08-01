package com.vulnscan.core.repository;

import com.vulnscan.core.entity.NucleiTemplatesetBindingEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface NucleiTemplatesetBindingRepository extends JpaRepository<NucleiTemplatesetBindingEntity, UUID> {
    List<NucleiTemplatesetBindingEntity> findByApplicationIdOrderByPriorityAscCreatedAtAsc(UUID applicationId);
    void deleteByApplicationId(UUID applicationId);
}
