package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 76 — cached OSV.dev package×version query result. */
@Entity
@Table(name = "osv_query_cache")
public class OsvQueryCacheEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 64)
    private String ecosystem;
    @Column(nullable = false, length = 255)
    private String packageName;
    @Column(nullable = false, length = 128)
    private String packageVersion;
    @Column(nullable = false, length = 512)
    private String cacheKey;
    @Column(length = 65536)
    private String vulnsJson;
    @Column(nullable = false)
    private int vulnCount = 0;
    @Column(nullable = false)
    private int hitCount = 0;
    @Column(nullable = false, length = 32)
    private String source = "LIVE";
    @Column(nullable = false)
    private Instant queriedAt = Instant.now();
    @Column(nullable = false)
    private Instant expiresAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getEcosystem() { return ecosystem; }
    public void setEcosystem(String ecosystem) { this.ecosystem = ecosystem; }
    public String getPackageName() { return packageName; }
    public void setPackageName(String packageName) { this.packageName = packageName; }
    public String getPackageVersion() { return packageVersion; }
    public void setPackageVersion(String packageVersion) { this.packageVersion = packageVersion; }
    public String getCacheKey() { return cacheKey; }
    public void setCacheKey(String cacheKey) { this.cacheKey = cacheKey; }
    public String getVulnsJson() { return vulnsJson; }
    public void setVulnsJson(String vulnsJson) { this.vulnsJson = vulnsJson; }
    public int getVulnCount() { return vulnCount; }
    public void setVulnCount(int vulnCount) { this.vulnCount = vulnCount; }
    public int getHitCount() { return hitCount; }
    public void setHitCount(int hitCount) { this.hitCount = hitCount; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getQueriedAt() { return queriedAt; }
    public void setQueriedAt(Instant queriedAt) { this.queriedAt = queriedAt; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
