package com.vulnscan.core.entity;

import com.vulnscan.core.domain.ScanTargetType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Lob;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "scan_schedules")
public class ScheduleEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private String cron;
    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private ScanTargetType targetType;
    @Column(nullable = false, length = 2048)
    private String target;
    @Lob
    private String optionsJson;
    private boolean enabled = true;
    private Instant lastRunAt;
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public String getCron() { return cron; }
    public void setCron(String cron) { this.cron = cron; }
    public ScanTargetType getTargetType() { return targetType; }
    public void setTargetType(ScanTargetType targetType) { this.targetType = targetType; }
    public String getTarget() { return target; }
    public void setTarget(String target) { this.target = target; }
    public String getOptionsJson() { return optionsJson; }
    public void setOptionsJson(String optionsJson) { this.optionsJson = optionsJson; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Instant getLastRunAt() { return lastRunAt; }
    public void setLastRunAt(Instant lastRunAt) { this.lastRunAt = lastRunAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
