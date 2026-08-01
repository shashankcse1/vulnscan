package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "tenants")
public class TenantEntity {
    @Id
    private UUID id;
    @Column(nullable = false, unique = true)
    private String slug;
    @Column(nullable = false)
    private String name;
    private Instant createdAt = Instant.now();
    private int scanQuota = 1000;
    private long scanCount;
    private Instant meterPeriodStart = Instant.now();
    private String stripeCustomerId;
    private String stripeSubscriptionId;
    private String billingStatus = "free";

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public String getSlug() { return slug; }
    public void setSlug(String slug) { this.slug = slug; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public int getScanQuota() { return scanQuota; }
    public void setScanQuota(int scanQuota) { this.scanQuota = scanQuota; }
    public long getScanCount() { return scanCount; }
    public void setScanCount(long scanCount) { this.scanCount = scanCount; }
    public Instant getMeterPeriodStart() { return meterPeriodStart; }
    public void setMeterPeriodStart(Instant meterPeriodStart) { this.meterPeriodStart = meterPeriodStart; }
    public String getStripeCustomerId() { return stripeCustomerId; }
    public void setStripeCustomerId(String stripeCustomerId) { this.stripeCustomerId = stripeCustomerId; }
    public String getStripeSubscriptionId() { return stripeSubscriptionId; }
    public void setStripeSubscriptionId(String stripeSubscriptionId) { this.stripeSubscriptionId = stripeSubscriptionId; }
    public String getBillingStatus() { return billingStatus; }
    public void setBillingStatus(String billingStatus) { this.billingStatus = billingStatus; }
}
