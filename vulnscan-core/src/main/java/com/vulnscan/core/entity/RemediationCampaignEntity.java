package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Lob;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "remediation_campaigns")
public class RemediationCampaignEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 256)
    private String campaignKey;
    @Column(length = 512)
    private String title;
    @Column(nullable = false, length = 64)
    private String status = "OPEN";
    private String assignee;
    private String playbookHint;
    @Lob
    private String findingIdsJson;
    private int findingCount;
    private Instant createdAt = Instant.now();
    private Instant updatedAt = Instant.now();
    @Column(length = 128)
    private String ticketKey;
    @Column(length = 1024)
    private String ticketUrl;
    @Column(length = 64)
    private String ticketProvider;
    /** Wave 30 — DefectDojo Product→Engagement link (Application = product). */
    private UUID applicationId;
    /** Wave 56 — lifecycle timestamps / closure. */
    private Instant startedAt;
    private Instant closedAt;
    @Column(length = 255)
    private String closedBy;
    @Column(length = 1024)
    private String closureReason;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public String getCampaignKey() { return campaignKey; }
    public void setCampaignKey(String campaignKey) { this.campaignKey = campaignKey; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getAssignee() { return assignee; }
    public void setAssignee(String assignee) { this.assignee = assignee; }
    public String getPlaybookHint() { return playbookHint; }
    public void setPlaybookHint(String playbookHint) { this.playbookHint = playbookHint; }
    public String getFindingIdsJson() { return findingIdsJson; }
    public void setFindingIdsJson(String findingIdsJson) { this.findingIdsJson = findingIdsJson; }
    public int getFindingCount() { return findingCount; }
    public void setFindingCount(int findingCount) { this.findingCount = findingCount; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getTicketKey() { return ticketKey; }
    public void setTicketKey(String ticketKey) { this.ticketKey = ticketKey; }
    public String getTicketUrl() { return ticketUrl; }
    public void setTicketUrl(String ticketUrl) { this.ticketUrl = ticketUrl; }
    public String getTicketProvider() { return ticketProvider; }
    public void setTicketProvider(String ticketProvider) { this.ticketProvider = ticketProvider; }
    public Instant getStartedAt() { return startedAt; }
    public void setStartedAt(Instant startedAt) { this.startedAt = startedAt; }
    public Instant getClosedAt() { return closedAt; }
    public void setClosedAt(Instant closedAt) { this.closedAt = closedAt; }
    public String getClosedBy() { return closedBy; }
    public void setClosedBy(String closedBy) { this.closedBy = closedBy; }
    public String getClosureReason() { return closureReason; }
    public void setClosureReason(String closureReason) { this.closureReason = closureReason; }
}
