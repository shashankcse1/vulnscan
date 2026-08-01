package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Lob;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "edr_agents")
public class EdrAgentEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private String provider;
    @Column(nullable = false)
    private String hostname;
    private String externalId;
    private String status;
    private String platform;
    private String agentVersion;
    private Instant lastSeenAt = Instant.now();
    private boolean contained;
    private String hostGroup;
    private String lastLoginUser;
    private String productType;
    private String ou;
    private String siteName;
    private boolean reducedFunctionality;
    private String cloudProvider;
    private String cloudInstanceId;
    @Lob
    private String metadataJson;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }
    public String getHostname() { return hostname; }
    public void setHostname(String hostname) { this.hostname = hostname; }
    public String getExternalId() { return externalId; }
    public void setExternalId(String externalId) { this.externalId = externalId; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getPlatform() { return platform; }
    public void setPlatform(String platform) { this.platform = platform; }
    public String getAgentVersion() { return agentVersion; }
    public void setAgentVersion(String agentVersion) { this.agentVersion = agentVersion; }
    public Instant getLastSeenAt() { return lastSeenAt; }
    public void setLastSeenAt(Instant lastSeenAt) { this.lastSeenAt = lastSeenAt; }
    public boolean isContained() { return contained; }
    public void setContained(boolean contained) { this.contained = contained; }
    public String getHostGroup() { return hostGroup; }
    public void setHostGroup(String hostGroup) { this.hostGroup = hostGroup; }
    public String getLastLoginUser() { return lastLoginUser; }
    public void setLastLoginUser(String lastLoginUser) { this.lastLoginUser = lastLoginUser; }
    public String getProductType() { return productType; }
    public void setProductType(String productType) { this.productType = productType; }
    public String getOu() { return ou; }
    public void setOu(String ou) { this.ou = ou; }
    public String getSiteName() { return siteName; }
    public void setSiteName(String siteName) { this.siteName = siteName; }
    public boolean isReducedFunctionality() { return reducedFunctionality; }
    public void setReducedFunctionality(boolean reducedFunctionality) { this.reducedFunctionality = reducedFunctionality; }
    public String getCloudProvider() { return cloudProvider; }
    public void setCloudProvider(String cloudProvider) { this.cloudProvider = cloudProvider; }
    public String getCloudInstanceId() { return cloudInstanceId; }
    public void setCloudInstanceId(String cloudInstanceId) { this.cloudInstanceId = cloudInstanceId; }
    public String getMetadataJson() { return metadataJson; }
    public void setMetadataJson(String metadataJson) { this.metadataJson = metadataJson; }
}
