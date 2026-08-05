package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 138 — NIS2 Art.23 incident notification case (lite). */
@Entity
@Table(name = "nis2_incidents")
public class Nis2IncidentEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String remoteId;
    @Column(nullable = false, length = 512)
    private String title;
    @Column(nullable = false, length = 32)
    private String severity = "HIGH";
    @Column(nullable = false, length = 32)
    private String status = "DETECTED";
    @Column(nullable = false, length = 32)
    private String entityType = "ESSENTIAL";
    @Column(length = 2048)
    private String impactSummary;
    private Instant earlyWarningDueAt;
    private Instant notificationDueAt;
    private Instant finalReportDueAt;
    private Instant earlyWarningSentAt;
    private Instant notificationSentAt;
    private Instant finalReportSentAt;
    private UUID relatedCvdCaseId;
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
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getEntityType() { return entityType; }
    public void setEntityType(String entityType) { this.entityType = entityType; }
    public String getImpactSummary() { return impactSummary; }
    public void setImpactSummary(String impactSummary) { this.impactSummary = impactSummary; }
    public Instant getEarlyWarningDueAt() { return earlyWarningDueAt; }
    public void setEarlyWarningDueAt(Instant earlyWarningDueAt) { this.earlyWarningDueAt = earlyWarningDueAt; }
    public Instant getNotificationDueAt() { return notificationDueAt; }
    public void setNotificationDueAt(Instant notificationDueAt) { this.notificationDueAt = notificationDueAt; }
    public Instant getFinalReportDueAt() { return finalReportDueAt; }
    public void setFinalReportDueAt(Instant finalReportDueAt) { this.finalReportDueAt = finalReportDueAt; }
    public Instant getEarlyWarningSentAt() { return earlyWarningSentAt; }
    public void setEarlyWarningSentAt(Instant earlyWarningSentAt) { this.earlyWarningSentAt = earlyWarningSentAt; }
    public Instant getNotificationSentAt() { return notificationSentAt; }
    public void setNotificationSentAt(Instant notificationSentAt) { this.notificationSentAt = notificationSentAt; }
    public Instant getFinalReportSentAt() { return finalReportSentAt; }
    public void setFinalReportSentAt(Instant finalReportSentAt) { this.finalReportSentAt = finalReportSentAt; }
    public UUID getRelatedCvdCaseId() { return relatedCvdCaseId; }
    public void setRelatedCvdCaseId(UUID relatedCvdCaseId) { this.relatedCvdCaseId = relatedCvdCaseId; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public String getRawJson() { return rawJson; }
    public void setRawJson(String rawJson) { this.rawJson = rawJson; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
