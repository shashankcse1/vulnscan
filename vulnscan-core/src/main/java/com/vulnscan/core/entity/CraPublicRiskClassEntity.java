package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 166 — CRA public risk-class / CE marking publish row (anonymous-safe). */
@Entity
@Table(name = "cra_public_risk_classes")
public class CraPublicRiskClassEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String productRemoteId;
    @Column(nullable = false, length = 32)
    private String riskClass = "DEFAULT";
    @Column(nullable = false)
    private boolean ceMarking = false;
    @Column(length = 512)
    private String intendedUseCue;
    @Column(nullable = false)
    private boolean published;
    @Column(length = 32)
    private String publicToken;
    @Column(nullable = false, length = 32)
    private String source = "SYNC";
    private Instant publishedAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getProductRemoteId() { return productRemoteId; }
    public void setProductRemoteId(String productRemoteId) { this.productRemoteId = productRemoteId; }
    public String getRiskClass() { return riskClass; }
    public void setRiskClass(String riskClass) { this.riskClass = riskClass; }
    public boolean isCeMarking() { return ceMarking; }
    public void setCeMarking(boolean ceMarking) { this.ceMarking = ceMarking; }
    public String getIntendedUseCue() { return intendedUseCue; }
    public void setIntendedUseCue(String intendedUseCue) { this.intendedUseCue = intendedUseCue; }
    public boolean isPublished() { return published; }
    public String getPublicToken() { return publicToken; }
    public void setPublicToken(String publicToken) { this.publicToken = publicToken; }
    public void setPublished(boolean published) { this.published = published; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getPublishedAt() { return publishedAt; }
    public void setPublishedAt(Instant publishedAt) { this.publishedAt = publishedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
