package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 169 — CSAF public advisory index row (anonymous-safe). */
@Entity
@Table(name = "csaf_public_advisories")
public class CsafPublicAdvisoryEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(length = 128)
    private String productRemoteId;
    @Column(nullable = false, length = 128)
    private String advisoryId;
    @Column(nullable = false, length = 128)
    private String remoteId;
    @Column(nullable = false, length = 512)
    private String title;
    @Column(length = 32)
    private String severityCue;
    @Column(nullable = false)
    private boolean published;
    @Column(length = 8192)
    private String documentJson;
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
    public String getAdvisoryId() { return advisoryId; }
    public void setAdvisoryId(String advisoryId) { this.advisoryId = advisoryId; }
    public String getRemoteId() { return remoteId; }
    public void setRemoteId(String remoteId) { this.remoteId = remoteId; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getSeverityCue() { return severityCue; }
    public void setSeverityCue(String severityCue) { this.severityCue = severityCue; }
    public boolean isPublished() { return published; }
    public void setPublished(boolean published) { this.published = published; }
    public String getDocumentJson() { return documentJson; }
    public void setDocumentJson(String documentJson) { this.documentJson = documentJson; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getPublishedAt() { return publishedAt; }
    public void setPublishedAt(Instant publishedAt) { this.publishedAt = publishedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
