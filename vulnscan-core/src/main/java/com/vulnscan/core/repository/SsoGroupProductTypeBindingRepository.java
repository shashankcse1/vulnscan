package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SsoGroupProductTypeBindingEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SsoGroupProductTypeBindingRepository extends JpaRepository<SsoGroupProductTypeBindingEntity, UUID> {
    List<SsoGroupProductTypeBindingEntity> findByProductTypeIdOrderByCreatedAtDesc(UUID productTypeId);
    Optional<SsoGroupProductTypeBindingEntity> findByProductTypeIdAndGroupCatalogId(UUID productTypeId, UUID groupCatalogId);
    List<SsoGroupProductTypeBindingEntity> findByGroupCatalogId(UUID groupCatalogId);
    long countByProductTypeId(UUID productTypeId);
    long count();
}
