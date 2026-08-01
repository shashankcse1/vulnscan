package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Lob;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 31 — Harbor-lite registry project (control-plane inventory, not a Harbor clone). */
@Entity
@Table(name = "registry_projects")
public class RegistryProjectEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private String name;
    @Column(nullable = false, length = 512)
    private String registryHost;
    @Column(nullable = false, length = 512)
    private String projectPath;
    @Column(length = 255)
    private String credentialsRef;
    private UUID tenantId;
    @Column(length = 512)
    private String tags;
    private UUID lastScanId;
    /** Wave 42 — previous lastScanId for CVE trend delta. */
    private UUID priorScanId;
    @Lob
    private String lastImagesJson;
    private Instant createdAt = Instant.now();
    private Instant updatedAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getRegistryHost() { return registryHost; }
    public void setRegistryHost(String registryHost) { this.registryHost = registryHost; }
    public String getProjectPath() { return projectPath; }
    public void setProjectPath(String projectPath) { this.projectPath = projectPath; }
    public String getCredentialsRef() { return credentialsRef; }
    public void setCredentialsRef(String credentialsRef) { this.credentialsRef = credentialsRef; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getTags() { return tags; }
    public void setTags(String tags) { this.tags = tags; }
    public UUID getLastScanId() { return lastScanId; }
    public void setLastScanId(UUID lastScanId) { this.lastScanId = lastScanId; }
    public UUID getPriorScanId() { return priorScanId; }
    public void setPriorScanId(UUID priorScanId) { this.priorScanId = priorScanId; }
    public String getLastImagesJson() { return lastImagesJson; }
    public void setLastImagesJson(String lastImagesJson) { this.lastImagesJson = lastImagesJson; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
