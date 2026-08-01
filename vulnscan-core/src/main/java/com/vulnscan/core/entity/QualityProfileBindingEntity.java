package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 68 — application ↔ quality profile binding (one profile per language). */
@Entity
@Table(name = "quality_profile_bindings")
public class QualityProfileBindingEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private UUID applicationId;
    @Column(nullable = false)
    private UUID profileId;
    @Column(nullable = false, length = 32)
    private String language;
    @Column(nullable = false)
    private boolean enabled = true;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    @Column(length = 255)
    private String createdBy;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public UUID getProfileId() { return profileId; }
    public void setProfileId(UUID profileId) { this.profileId = profileId; }
    public String getLanguage() { return language; }
    public void setLanguage(String language) { this.language = language; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
}
