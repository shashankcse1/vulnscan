package com.vulnscan.core.repository;

import com.vulnscan.core.entity.QualityProfileBindingEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface QualityProfileBindingRepository extends JpaRepository<QualityProfileBindingEntity, UUID> {
    List<QualityProfileBindingEntity> findByApplicationIdOrderByLanguageAsc(UUID applicationId);
    void deleteByApplicationId(UUID applicationId);
}
