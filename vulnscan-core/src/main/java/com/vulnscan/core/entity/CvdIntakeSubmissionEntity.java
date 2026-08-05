package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 144 — public CVD reporter intake submission (CRA Art.14 form lite). */
@Entity
@Table(name = "cvd_intake_submissions")
public class CvdIntakeSubmissionEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String remoteId;
    @Column(length = 128)
    private String reporterEmailHash;
    @Column(nullable = false, length = 32)
    private String reporterChannel = "FORM";
    @Column(nullable = false, length = 512)
    private String title;
    @Column(length = 64)
    private String cve;
    @Column(length = 32)
    private String severity;
    @Column(length = 128)
    private String productRemoteId;
    @Column(nullable = false, length = 32)
    private String status = "RECEIVED";
    @Column(length = 32)
    private String triageStatus = "PENDING";
    @Column(length = 512)
    private String triageCue;
    private UUID caseId;
    @Column(length = 4096)
    private String detail;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getRemoteId() { return remoteId; }
    public void setRemoteId(String remoteId) { this.remoteId = remoteId; }
    public String getReporterEmailHash() { return reporterEmailHash; }
    public void setReporterEmailHash(String reporterEmailHash) { this.reporterEmailHash = reporterEmailHash; }
    public String getReporterChannel() { return reporterChannel; }
    public void setReporterChannel(String reporterChannel) { this.reporterChannel = reporterChannel; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getCve() { return cve; }
    public void setCve(String cve) { this.cve = cve; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public String getProductRemoteId() { return productRemoteId; }
    public void setProductRemoteId(String productRemoteId) { this.productRemoteId = productRemoteId; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getTriageStatus() { return triageStatus; }
    public void setTriageStatus(String triageStatus) { this.triageStatus = triageStatus; }
    public String getTriageCue() { return triageCue; }
    public void setTriageCue(String triageCue) { this.triageCue = triageCue; }
    public UUID getCaseId() { return caseId; }
    public void setCaseId(UUID caseId) { this.caseId = caseId; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
