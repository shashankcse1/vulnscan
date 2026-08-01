package com.vulnscan.core.entity;

import com.vulnscan.core.tenant.TenantScope;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Lob;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "cloud_assets",
        uniqueConstraints = @UniqueConstraint(columnNames = {"tenant_id", "provider", "external_id"}))
public class CloudAssetEntity {
    @Id
    private UUID id;
    /** Non-null; {@link TenantScope#UNSCOPED} for global/single-tenant. */
    @Column(nullable = false)
    private UUID tenantId = TenantScope.UNSCOPED;
    @Column(nullable = false)
    private String provider;
    @Column(nullable = false)
    private String assetType;
    @Column(nullable = false)
    private String externalId;
    private String name;
    private String region;
    private String accountId;
    private boolean publicExposure;
    /** Business criticality 1 (low) .. 5 (critical); default 3. */
    private int criticality = 3;
    @Lob
    private String tagsJson;
    @Lob
    private String metadataJson;
    private Instant lastSeenAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = TenantScope.normalize(tenantId); }
    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }
    public String getAssetType() { return assetType; }
    public void setAssetType(String assetType) { this.assetType = assetType; }
    public String getExternalId() { return externalId; }
    public void setExternalId(String externalId) { this.externalId = externalId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getRegion() { return region; }
    public void setRegion(String region) { this.region = region; }
    public String getAccountId() { return accountId; }
    public void setAccountId(String accountId) { this.accountId = accountId; }
    public boolean isPublicExposure() { return publicExposure; }
    public void setPublicExposure(boolean publicExposure) { this.publicExposure = publicExposure; }
    public int getCriticality() { return criticality; }
    public void setCriticality(int criticality) { this.criticality = criticality; }
    public String getTagsJson() { return tagsJson; }
    public void setTagsJson(String tagsJson) { this.tagsJson = tagsJson; }
    public String getMetadataJson() { return metadataJson; }
    public void setMetadataJson(String metadataJson) { this.metadataJson = metadataJson; }
    public Instant getLastSeenAt() { return lastSeenAt; }
    public void setLastSeenAt(Instant lastSeenAt) { this.lastSeenAt = lastSeenAt; }
}
