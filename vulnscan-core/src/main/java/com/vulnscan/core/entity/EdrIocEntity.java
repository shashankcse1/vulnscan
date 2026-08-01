package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "edr_iocs")
public class EdrIocEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private String provider;
    private String externalId;
    @Column(nullable = false)
    private String iocType;
    @Column(name = "ioc_value", nullable = false)
    private String value;
    private String action = "detect";
    private String severity = "MEDIUM";
    private String source;
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }
    public String getExternalId() { return externalId; }
    public void setExternalId(String externalId) { this.externalId = externalId; }
    public String getIocType() { return iocType; }
    public void setIocType(String iocType) { this.iocType = iocType; }
    public String getValue() { return value; }
    public void setValue(String value) { this.value = value; }
    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
