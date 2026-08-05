package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ProductTypeAclEvaluationEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface ProductTypeAclEvaluationRepository extends JpaRepository<ProductTypeAclEvaluationEntity, UUID> {
    List<ProductTypeAclEvaluationEntity> findTop100ByProductTypeIdOrderByCreatedAtDesc(UUID productTypeId);
    List<ProductTypeAclEvaluationEntity> findTop100ByOrderByCreatedAtDesc();
    long countByProductTypeId(UUID productTypeId);
    long countByProductTypeIdAndDecision(UUID productTypeId, String decision);
}
