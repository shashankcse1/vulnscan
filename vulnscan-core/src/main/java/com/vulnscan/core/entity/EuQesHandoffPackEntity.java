package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 184 — external QES handoff pack lite. Not eIDAS QES / not TSP product. */
@Entity
@Table(name = "eu_qes_handoff_packs")
public class EuQesHandoffPackEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 64)
    private String remoteId;
    @Column(nullable = false, length = 16)
    private String status = "READY";
    private UUID capsuleId;
    @Column(length = 128)
    private String capsuleHash;
    @Column(nullable = false, length = 32)
    private String docCue = "LAB_CUE";
    @Column(length = 4096)
    private String tspFieldsJson;
    @Column(length = 4096)
    private String checklistJson;
    @Column(length = 16384)
    private String articleTraceJson;
    @Column(length = 2048)
    private String receiptStub;
    /** Wave 214 — hash returned by external TSP cue (compared to capsuleHash). */
    @Column(length = 128)
    private String returnedHash;
    private Instant returnedAt;
    private Boolean hashMatch;
    @Column(length = 2048)
    private String detail;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    @Column(nullable = false)
    private Instant updatedAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getRemoteId() { return remoteId; }
    public void setRemoteId(String remoteId) { this.remoteId = remoteId; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public UUID getCapsuleId() { return capsuleId; }
    public void setCapsuleId(UUID capsuleId) { this.capsuleId = capsuleId; }
    public String getCapsuleHash() { return capsuleHash; }
    public void setCapsuleHash(String capsuleHash) { this.capsuleHash = capsuleHash; }
    public String getDocCue() { return docCue; }
    public void setDocCue(String docCue) { this.docCue = docCue; }
    public String getTspFieldsJson() { return tspFieldsJson; }
    public void setTspFieldsJson(String tspFieldsJson) { this.tspFieldsJson = tspFieldsJson; }
    public String getChecklistJson() { return checklistJson; }
    public void setChecklistJson(String checklistJson) { this.checklistJson = checklistJson; }
    public String getArticleTraceJson() { return articleTraceJson; }
    public void setArticleTraceJson(String articleTraceJson) { this.articleTraceJson = articleTraceJson; }
    public String getReceiptStub() { return receiptStub; }
    public void setReceiptStub(String receiptStub) { this.receiptStub = receiptStub; }
    public String getReturnedHash() { return returnedHash; }
    public void setReturnedHash(String returnedHash) { this.returnedHash = returnedHash; }
    public Instant getReturnedAt() { return returnedAt; }
    public void setReturnedAt(Instant returnedAt) { this.returnedAt = returnedAt; }
    public Boolean getHashMatch() { return hashMatch; }
    public void setHashMatch(Boolean hashMatch) { this.hashMatch = hashMatch; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
