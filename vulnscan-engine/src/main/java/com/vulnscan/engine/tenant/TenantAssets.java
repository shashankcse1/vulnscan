package com.vulnscan.engine.tenant;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Tenant-aware cloud asset lookups for CNAPP write/read paths.
 */
public final class TenantAssets {

    private TenantAssets() {}

    public static List<CloudAssetEntity> list(CloudAssetRepository repo) {
        return list(repo, TenantScope.current());
    }

    public static List<CloudAssetEntity> list(CloudAssetRepository repo, UUID tenantId) {
        return tenantId == null
                ? repo.findAll()
                : repo.findByTenantId(TenantScope.normalize(tenantId));
    }

    public static Optional<CloudAssetEntity> find(CloudAssetRepository repo, String provider, String externalId) {
        return find(repo, TenantScope.current(), provider, externalId);
    }

    public static Optional<CloudAssetEntity> find(CloudAssetRepository repo, UUID tenantId,
                                                  String provider, String externalId) {
        if (tenantId != null) {
            return repo.findByTenantIdAndProviderAndExternalId(
                    TenantScope.normalize(tenantId), provider, externalId);
        }
        Optional<CloudAssetEntity> unscoped = repo.findByTenantIdAndProviderAndExternalId(
                TenantScope.UNSCOPED, provider, externalId);
        if (unscoped.isPresent()) return unscoped;
        return repo.findByProviderAndExternalId(provider, externalId);
    }
}
