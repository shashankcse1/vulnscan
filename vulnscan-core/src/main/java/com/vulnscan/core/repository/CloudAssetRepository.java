package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CloudAssetEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CloudAssetRepository extends JpaRepository<CloudAssetEntity, UUID> {
    Optional<CloudAssetEntity> findByProviderAndExternalId(String provider, String externalId);

    Optional<CloudAssetEntity> findByTenantIdAndProviderAndExternalId(
            UUID tenantId, String provider, String externalId);

    List<CloudAssetEntity> findByProvider(String provider);

    List<CloudAssetEntity> findByTenantId(UUID tenantId);

    long countByPublicExposureTrue();

    long countByTenantIdAndPublicExposureTrue(UUID tenantId);
}
