package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Lob;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "edr_synced_assets",
        uniqueConstraints = @UniqueConstraint(columnNames = {"provider", "kind", "external_id"}))
public class EdrSyncedAssetEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private String provider = "crowdstrike";
    /** host-group | discover-app | sensor-token | zta | user | response-policy | device-control */
    @Column(nullable = false)
    private String kind;
    private String externalId;
    @Column(nullable = false)
    private String name;
    private String status;
    @Lob
    private String metadataJson;
    private Instant syncedAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }
    public String getKind() { return kind; }
    public void setKind(String kind) { this.kind = kind; }
    public String getExternalId() { return externalId; }
    public void setExternalId(String externalId) { this.externalId = externalId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getMetadataJson() { return metadataJson; }
    public void setMetadataJson(String metadataJson) { this.metadataJson = metadataJson; }
    public Instant getSyncedAt() { return syncedAt; }
    public void setSyncedAt(Instant syncedAt) { this.syncedAt = syncedAt; }
}
