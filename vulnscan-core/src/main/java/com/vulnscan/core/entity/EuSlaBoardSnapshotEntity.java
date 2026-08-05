package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 168 — EU SLA operations board snapshot row. */
@Entity
@Table(name = "eu_sla_board_snapshots")
public class EuSlaBoardSnapshotEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(length = 64)
    private String scoreCue;
    @Column(length = 4096)
    private String openCountsJson;
    @Column(length = 16384)
    private String detailJson;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getScoreCue() { return scoreCue; }
    public void setScoreCue(String scoreCue) { this.scoreCue = scoreCue; }
    public String getOpenCountsJson() { return openCountsJson; }
    public void setOpenCountsJson(String openCountsJson) { this.openCountsJson = openCountsJson; }
    public String getDetailJson() { return detailJson; }
    public void setDetailJson(String detailJson) { this.detailJson = detailJson; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
