package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ProductTypeMemberEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ProductTypeMemberRepository extends JpaRepository<ProductTypeMemberEntity, UUID> {
    List<ProductTypeMemberEntity> findByProductTypeIdOrderByCreatedAtDesc(UUID productTypeId);
    Optional<ProductTypeMemberEntity> findByProductTypeIdAndSubjectIgnoreCase(UUID productTypeId, String subject);
    List<ProductTypeMemberEntity> findBySubjectIgnoreCaseOrderByCreatedAtDesc(String subject);
    List<ProductTypeMemberEntity> findByProductTypeIdAndSource(UUID productTypeId, String source);
    long countByProductTypeId(UUID productTypeId);
    long countBySource(String source);
}
