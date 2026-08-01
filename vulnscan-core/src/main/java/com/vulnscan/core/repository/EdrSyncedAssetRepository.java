package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EdrSyncedAssetRepository extends JpaRepository<EdrSyncedAssetEntity, UUID> {
    Optional<EdrSyncedAssetEntity> findByProviderAndKindAndExternalId(String provider, String kind, String externalId);

    List<EdrSyncedAssetEntity> findByKindOrderByNameAsc(String kind);

    List<EdrSyncedAssetEntity> findByProviderAndKindOrderByNameAsc(String provider, String kind);

    long countByKind(String kind);
}
