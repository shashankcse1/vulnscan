package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 199 — one customer evidence handoff manifest run. */
@Entity
@Table(name = "mssp_portal_handoff_runs")
public class MsspPortalHandoffRunEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private UUID customerId;
    @Column(length = 128)
    private String customerRemoteId;
    private UUID customerTenantId;
    @Column(nullable = false, length = 32)
    private String status = "READY";
    @Column(nullable = false)
    private boolean dryRun;
    @Column(length = 64)
    private String manifestHash;
    @Column(length = 4096)
    private String sectionHashesJson;
    @Column(length = 64)
    private String envelopeKeyId;
    @Column(nullable = false)
    private boolean enveloped;
    @Column(nullable = false)
    private int sectionCount;
    @Column(length = 1024)
    private String detail;
    @Column(length = 255)
    private String actor;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getCustomerId() { return customerId; }
    public void setCustomerId(UUID customerId) { this.customerId = customerId; }
    public String getCustomerRemoteId() { return customerRemoteId; }
    public void setCustomerRemoteId(String customerRemoteId) { this.customerRemoteId = customerRemoteId; }
    public UUID getCustomerTenantId() { return customerTenantId; }
    public void setCustomerTenantId(UUID customerTenantId) { this.customerTenantId = customerTenantId; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public boolean isDryRun() { return dryRun; }
    public void setDryRun(boolean dryRun) { this.dryRun = dryRun; }
    public String getManifestHash() { return manifestHash; }
    public void setManifestHash(String manifestHash) { this.manifestHash = manifestHash; }
    public String getSectionHashesJson() { return sectionHashesJson; }
    public void setSectionHashesJson(String sectionHashesJson) { this.sectionHashesJson = sectionHashesJson; }
    public String getEnvelopeKeyId() { return envelopeKeyId; }
    public void setEnvelopeKeyId(String envelopeKeyId) { this.envelopeKeyId = envelopeKeyId; }
    public boolean isEnveloped() { return enveloped; }
    public void setEnveloped(boolean enveloped) { this.enveloped = enveloped; }
    public int getSectionCount() { return sectionCount; }
    public void setSectionCount(int sectionCount) { this.sectionCount = sectionCount; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
