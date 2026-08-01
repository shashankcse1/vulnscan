package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 31 — DefectDojo Endpoint lite under an engagement. */
@Entity
@Table(name = "engagement_endpoints")
public class EngagementEndpointEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private UUID engagementId;
    @Column(length = 512)
    private String host;
    @Column(length = 1024)
    private String path;
    @Column(length = 32)
    private String method;
    private int findingsCount;
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getEngagementId() { return engagementId; }
    public void setEngagementId(UUID engagementId) { this.engagementId = engagementId; }
    public String getHost() { return host; }
    public void setHost(String host) { this.host = host; }
    public String getPath() { return path; }
    public void setPath(String path) { this.path = path; }
    public String getMethod() { return method; }
    public void setMethod(String method) { this.method = method; }
    public int getFindingsCount() { return findingsCount; }
    public void setFindingsCount(int findingsCount) { this.findingsCount = findingsCount; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
