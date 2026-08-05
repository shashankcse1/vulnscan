package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 133 — CRA coordinated vulnerability disclosure case (lite). */
@Entity
@Table(name = "cvd_cases")
public class CvdCaseEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String remoteId;
    @Column(nullable = false, length = 512)
    private String title;
    @Column(length = 64)
    private String cve;
    @Column(length = 32)
    private String severity;
    private UUID productId;
    @Column(nullable = false, length = 32)
    private String status = "RECEIVED";
    @Column(nullable = false, length = 32)
    private String reporterChannel = "EMAIL";
    @Column(nullable = false)
    private Instant receivedAt = Instant.now();
    private Instant triageDueAt;
    private Instant fixDueAt;
    private Instant disclosedAt;
    private UUID csafAdvisoryId;
    @Column(length = 2048)
    private String summary;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(length = 4096)
    private String rawJson;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getRemoteId() { return remoteId; }
    public void setRemoteId(String remoteId) { this.remoteId = remoteId; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getCve() { return cve; }
    public void setCve(String cve) { this.cve = cve; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public UUID getProductId() { return productId; }
    public void setProductId(UUID productId) { this.productId = productId; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getReporterChannel() { return reporterChannel; }
    public void setReporterChannel(String reporterChannel) { this.reporterChannel = reporterChannel; }
    public Instant getReceivedAt() { return receivedAt; }
    public void setReceivedAt(Instant receivedAt) { this.receivedAt = receivedAt; }
    public Instant getTriageDueAt() { return triageDueAt; }
    public void setTriageDueAt(Instant triageDueAt) { this.triageDueAt = triageDueAt; }
    public Instant getFixDueAt() { return fixDueAt; }
    public void setFixDueAt(Instant fixDueAt) { this.fixDueAt = fixDueAt; }
    public Instant getDisclosedAt() { return disclosedAt; }
    public void setDisclosedAt(Instant disclosedAt) { this.disclosedAt = disclosedAt; }
    public UUID getCsafAdvisoryId() { return csafAdvisoryId; }
    public void setCsafAdvisoryId(UUID csafAdvisoryId) { this.csafAdvisoryId = csafAdvisoryId; }
    public String getSummary() { return summary; }
    public void setSummary(String summary) { this.summary = summary; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public String getRawJson() { return rawJson; }
    public void setRawJson(String rawJson) { this.rawJson = rawJson; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
