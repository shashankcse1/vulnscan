package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 39 — scheduled Dependabot-style auto Fix-PR config. */
@Entity
@Table(name = "auto_pr_config")
public class AutoPrConfigEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    private boolean enabled;
    private boolean dryRun = true;
    @Column(length = 64)
    private String ecosystem;
    /** Wave 40 — comma-separated ecosystems (npm,maven,pip,go,cargo,nuget). */
    @Column(length = 512)
    private String ecosystems;
    /** Wave 46 — JSON array of group rules: ecosystem, dependencyType, maxMembers, name. */
    @Column(length = 4096)
    private String groupRules;
    /**
     * Wave 54 — JSON array of repo targets:
     * [{ownerRepo, baseBranch?, ecosystems?, enabled?}].
     */
    @Column(length = 8192)
    private String reposJson;
    /**
     * Wave 78 — JSON allowlist of orgs:
     * [{orgLogin, enabled?}]. Empty = all orgs.
     */
    @Column(length = 4096)
    private String orgsJson;
    @Column(length = 255)
    private String ownerRepo;
    @Column(nullable = false, length = 128)
    private String baseBranch = "main";
    private int maxPrsPerTick = 5;
    private Instant lastRunAt;
    @Column(length = 64)
    private String lastStatus;
    private int lastPlanned;
    private Instant updatedAt = Instant.now();
    @Column(length = 255)
    private String updatedBy;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public boolean isDryRun() { return dryRun; }
    public void setDryRun(boolean dryRun) { this.dryRun = dryRun; }
    public String getEcosystem() { return ecosystem; }
    public void setEcosystem(String ecosystem) { this.ecosystem = ecosystem; }
    public String getEcosystems() { return ecosystems; }
    public void setEcosystems(String ecosystems) { this.ecosystems = ecosystems; }
    public String getGroupRules() { return groupRules; }
    public void setGroupRules(String groupRules) { this.groupRules = groupRules; }
    public String getReposJson() { return reposJson; }
    public void setReposJson(String reposJson) { this.reposJson = reposJson; }
    public String getOrgsJson() { return orgsJson; }
    public void setOrgsJson(String orgsJson) { this.orgsJson = orgsJson; }
    public String getOwnerRepo() { return ownerRepo; }
    public void setOwnerRepo(String ownerRepo) { this.ownerRepo = ownerRepo; }
    public String getBaseBranch() { return baseBranch; }
    public void setBaseBranch(String baseBranch) { this.baseBranch = baseBranch; }
    public int getMaxPrsPerTick() { return maxPrsPerTick; }
    public void setMaxPrsPerTick(int maxPrsPerTick) { this.maxPrsPerTick = maxPrsPerTick; }
    public Instant getLastRunAt() { return lastRunAt; }
    public void setLastRunAt(Instant lastRunAt) { this.lastRunAt = lastRunAt; }
    public String getLastStatus() { return lastStatus; }
    public void setLastStatus(String lastStatus) { this.lastStatus = lastStatus; }
    public int getLastPlanned() { return lastPlanned; }
    public void setLastPlanned(int lastPlanned) { this.lastPlanned = lastPlanned; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }
}
