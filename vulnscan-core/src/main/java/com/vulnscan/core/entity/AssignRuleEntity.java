package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 38 — auto-assignment rule for open findings. */
@Entity
@Table(name = "assign_rules")
public class AssignRuleEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String name;
    @Column(length = 32)
    private String matchSeverity;
    @Column(length = 64)
    private String matchCategory;
    private Boolean matchKev;
    private boolean matchUnassigned = true;
    @Column(nullable = false, length = 255)
    private String assignee;
    private int priority = 100;
    private boolean enabled = true;
    private Instant createdAt = Instant.now();
    @Column(length = 255)
    private String createdBy;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getMatchSeverity() { return matchSeverity; }
    public void setMatchSeverity(String matchSeverity) { this.matchSeverity = matchSeverity; }
    public String getMatchCategory() { return matchCategory; }
    public void setMatchCategory(String matchCategory) { this.matchCategory = matchCategory; }
    public Boolean getMatchKev() { return matchKev; }
    public void setMatchKev(Boolean matchKev) { this.matchKev = matchKev; }
    public boolean isMatchUnassigned() { return matchUnassigned; }
    public void setMatchUnassigned(boolean matchUnassigned) { this.matchUnassigned = matchUnassigned; }
    public String getAssignee() { return assignee; }
    public void setAssignee(String assignee) { this.assignee = assignee; }
    public int getPriority() { return priority; }
    public void setPriority(int priority) { this.priority = priority; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
}
