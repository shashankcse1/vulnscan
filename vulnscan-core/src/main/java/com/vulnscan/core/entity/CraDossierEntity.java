package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 141 — CRA Annex VII technical documentation dossier lite. */
@Entity
@Table(name = "cra_dossiers")
public class CraDossierEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(length = 128)
    private String remoteId;
    private UUID productId;
    @Column(nullable = false, length = 255)
    private String title;
    @Column(nullable = false, length = 32)
    private String status = "DRAFT";
    @Column(nullable = false)
    private int sectionCount;
    @Column(nullable = false)
    private int completenessPercent;
    @Column(length = 4096)
    private String summaryJson;
    @Column(length = 16384)
    private String exportJson;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    private Instant generatedAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getRemoteId() { return remoteId; }
    public void setRemoteId(String remoteId) { this.remoteId = remoteId; }
    public UUID getProductId() { return productId; }
    public void setProductId(UUID productId) { this.productId = productId; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public int getSectionCount() { return sectionCount; }
    public void setSectionCount(int sectionCount) { this.sectionCount = sectionCount; }
    public int getCompletenessPercent() { return completenessPercent; }
    public void setCompletenessPercent(int completenessPercent) { this.completenessPercent = completenessPercent; }
    public String getSummaryJson() { return summaryJson; }
    public void setSummaryJson(String summaryJson) { this.summaryJson = summaryJson; }
    public String getExportJson() { return exportJson; }
    public void setExportJson(String exportJson) { this.exportJson = exportJson; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getGeneratedAt() { return generatedAt; }
    public void setGeneratedAt(Instant generatedAt) { this.generatedAt = generatedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
