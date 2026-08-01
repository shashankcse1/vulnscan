package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 61 — DefectDojo-style engagement notes. */
@Entity
@Table(name = "engagement_notes")
public class EngagementNoteEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private UUID engagementId;
    private UUID tenantId;
    @Column(length = 255)
    private String author;
    @Column(nullable = false, length = 8192)
    private String body;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getEngagementId() { return engagementId; }
    public void setEngagementId(UUID engagementId) { this.engagementId = engagementId; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getAuthor() { return author; }
    public void setAuthor(String author) { this.author = author; }
    public String getBody() { return body; }
    public void setBody(String body) { this.body = body; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
