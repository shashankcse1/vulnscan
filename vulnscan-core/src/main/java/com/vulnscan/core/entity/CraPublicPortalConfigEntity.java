package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 172 — CRA public manufacturer portal meta config (lite). */
@Entity
@Table(name = "cra_public_portal_configs")
public class CraPublicPortalConfigEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 255)
    private String orgName;
    @Column(length = 255)
    private String disclosureEmail;
    @Column(length = 1024)
    private String disclosureUrl;
    @Column(nullable = false)
    private boolean publicEnabled = true;
    @Column(length = 8192)
    private String summaryJson;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getOrgName() { return orgName; }
    public void setOrgName(String orgName) { this.orgName = orgName; }
    public String getDisclosureEmail() { return disclosureEmail; }
    public void setDisclosureEmail(String disclosureEmail) { this.disclosureEmail = disclosureEmail; }
    public String getDisclosureUrl() { return disclosureUrl; }
    public void setDisclosureUrl(String disclosureUrl) { this.disclosureUrl = disclosureUrl; }
    public boolean isPublicEnabled() { return publicEnabled; }
    public void setPublicEnabled(boolean publicEnabled) { this.publicEnabled = publicEnabled; }
    public String getSummaryJson() { return summaryJson; }
    public void setSummaryJson(String summaryJson) { this.summaryJson = summaryJson; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
