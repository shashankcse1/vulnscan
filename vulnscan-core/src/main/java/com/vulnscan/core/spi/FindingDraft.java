package com.vulnscan.core.spi;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;

public class FindingDraft {
    private String title;
    private String description;
    private Severity severity = Severity.MEDIUM;
    private FindingCategory category = FindingCategory.INFO;
    private String subCategory;
    private String language;
    private String ecosystem;
    private String cveId;
    private String cweId;
    private Double epss;
    private boolean kev;
    private Exposure exposure = Exposure.UNKNOWN;
    private String complianceTags;
    private String packageName;
    private String packageVersion;
    private String location;
    private String remediation;
    private String fingerprint;
    private boolean redacted;
    private String engineUsed;
    private String rawTool;
    private String rawEvidence;
    private String playbookId;

    public String getTitle() {
        return title;
    }

    public FindingDraft setTitle(String title) {
        this.title = title;
        return this;
    }

    public String getDescription() {
        return description;
    }

    public FindingDraft setDescription(String description) {
        this.description = description;
        return this;
    }

    public Severity getSeverity() {
        return severity;
    }

    public FindingDraft setSeverity(Severity severity) {
        this.severity = severity;
        return this;
    }

    public FindingCategory getCategory() {
        return category;
    }

    public FindingDraft setCategory(FindingCategory category) {
        this.category = category;
        return this;
    }

    public String getSubCategory() {
        return subCategory;
    }

    public FindingDraft setSubCategory(String subCategory) {
        this.subCategory = subCategory;
        return this;
    }

    public String getLanguage() {
        return language;
    }

    public FindingDraft setLanguage(String language) {
        this.language = language;
        return this;
    }

    public String getEcosystem() {
        return ecosystem;
    }

    public FindingDraft setEcosystem(String ecosystem) {
        this.ecosystem = ecosystem;
        return this;
    }

    public String getCveId() {
        return cveId;
    }

    public FindingDraft setCveId(String cveId) {
        this.cveId = cveId;
        return this;
    }

    public String getCweId() {
        return cweId;
    }

    public FindingDraft setCweId(String cweId) {
        this.cweId = cweId;
        return this;
    }

    public Double getEpss() {
        return epss;
    }

    public FindingDraft setEpss(Double epss) {
        this.epss = epss;
        return this;
    }

    public boolean isKev() {
        return kev;
    }

    public FindingDraft setKev(boolean kev) {
        this.kev = kev;
        return this;
    }

    public Exposure getExposure() {
        return exposure;
    }

    public FindingDraft setExposure(Exposure exposure) {
        this.exposure = exposure;
        return this;
    }

    public String getComplianceTags() {
        return complianceTags;
    }

    public FindingDraft setComplianceTags(String complianceTags) {
        this.complianceTags = complianceTags;
        return this;
    }

    public String getPackageName() {
        return packageName;
    }

    public FindingDraft setPackageName(String packageName) {
        this.packageName = packageName;
        return this;
    }

    public String getPackageVersion() {
        return packageVersion;
    }

    public FindingDraft setPackageVersion(String packageVersion) {
        this.packageVersion = packageVersion;
        return this;
    }

    public String getLocation() {
        return location;
    }

    public FindingDraft setLocation(String location) {
        this.location = location;
        return this;
    }

    public String getRemediation() {
        return remediation;
    }

    public FindingDraft setRemediation(String remediation) {
        this.remediation = remediation;
        return this;
    }

    public String getFingerprint() {
        return fingerprint;
    }

    public FindingDraft setFingerprint(String fingerprint) {
        this.fingerprint = fingerprint;
        return this;
    }

    public boolean isRedacted() {
        return redacted;
    }

    public FindingDraft setRedacted(boolean redacted) {
        this.redacted = redacted;
        return this;
    }

    public String getEngineUsed() {
        return engineUsed;
    }

    public FindingDraft setEngineUsed(String engineUsed) {
        this.engineUsed = engineUsed;
        return this;
    }

    public String getRawTool() {
        return rawTool;
    }

    public FindingDraft setRawTool(String rawTool) {
        this.rawTool = rawTool;
        return this;
    }

    public String getRawEvidence() {
        return rawEvidence;
    }

    public FindingDraft setRawEvidence(String rawEvidence) {
        this.rawEvidence = rawEvidence;
        return this;
    }

    public String getPlaybookId() {
        return playbookId;
    }

    public FindingDraft setPlaybookId(String playbookId) {
        this.playbookId = playbookId;
        return this;
    }
}
