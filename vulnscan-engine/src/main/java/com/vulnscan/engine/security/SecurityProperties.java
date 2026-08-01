package com.vulnscan.engine.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

@ConfigurationProperties(prefix = "vulnscan.security")
public class SecurityProperties {

    /**
     * When non-blank, all API requests (except health) require header X-API-Key.
     */
    private String apiKey = "";

    /**
     * Require explicit ownedTarget=true option for WEB_APP / NETWORK / API scans.
     */
    private boolean requireOwnedTargetAttestation = true;

    /**
     * Block scans to link-local / cloud metadata / private ranges unless allowPrivateTargets.
     */
    private boolean blockPrivateTargets = true;

    private boolean allowPrivateTargets = false;

    /**
     * Filesystem scan roots must be under one of these absolute prefixes.
     * Empty list = allow any absolute path that exists (dev only).
     */
    private List<String> allowedPathRoots = new ArrayList<>();

    /**
     * Never persist plaintext secret matches.
     */
    private boolean forceSecretRedaction = true;

    private int maxScanDepth = 8;
    private int maxFilesPerScan = 8000;

    /**
     * Wave 33 — optional API client IP allowlist (CIDR or exact IPv4). Empty = allow all.
     * Env: {@code VULNSCAN_ALLOWED_CIDRS=10.0.0.0/8,192.168.0.0/16}.
     */
    private List<String> allowedCidrs = new ArrayList<>();

    /**
     * Wave 33 — per-subject/IP requests per minute (0 = disabled).
     * Env: {@code VULNSCAN_API_RATE_LIMIT}.
     */
    private int apiRateLimitPerMinute = 0;

    /**
     * Wave 35 — require TLS client certificate (mTLS) for /api and /actuator (except health).
     * Env: {@code VULNSCAN_MTLS_REQUIRED=true}. Ingress should set {@code X-SSL-Client-Verify: SUCCESS}
     * and {@code X-SSL-Client-DN} when terminating TLS.
     */
    private boolean mtlsRequired = false;

    /** Comma-separated allowed client cert CN/SAN substrings (empty = any verified cert). */
    private List<String> mtlsAllowedDns = new ArrayList<>();

    public String getApiKey() {
        return apiKey;
    }

    public void setApiKey(String apiKey) {
        this.apiKey = apiKey;
    }

    public boolean isRequireOwnedTargetAttestation() {
        return requireOwnedTargetAttestation;
    }

    public void setRequireOwnedTargetAttestation(boolean requireOwnedTargetAttestation) {
        this.requireOwnedTargetAttestation = requireOwnedTargetAttestation;
    }

    public boolean isBlockPrivateTargets() {
        return blockPrivateTargets;
    }

    public void setBlockPrivateTargets(boolean blockPrivateTargets) {
        this.blockPrivateTargets = blockPrivateTargets;
    }

    public boolean isAllowPrivateTargets() {
        return allowPrivateTargets;
    }

    public void setAllowPrivateTargets(boolean allowPrivateTargets) {
        this.allowPrivateTargets = allowPrivateTargets;
    }

    public List<String> getAllowedPathRoots() {
        return allowedPathRoots;
    }

    public void setAllowedPathRoots(List<String> allowedPathRoots) {
        this.allowedPathRoots = expandPathRoots(allowedPathRoots);
    }

    /** Split comma-separated env values (e.g. {@code VULNSCAN_ALLOWED_PATHS=/a,/b}). */
    static List<String> expandPathRoots(List<String> in) {
        List<String> out = new ArrayList<>();
        if (in == null) return out;
        for (String r : in) {
            if (r == null || r.isBlank()) continue;
            for (String part : r.split(",")) {
                String t = part.trim();
                if (!t.isBlank()) out.add(t);
            }
        }
        return out;
    }

    public boolean isForceSecretRedaction() {
        return forceSecretRedaction;
    }

    public void setForceSecretRedaction(boolean forceSecretRedaction) {
        this.forceSecretRedaction = forceSecretRedaction;
    }

    public int getMaxScanDepth() {
        return maxScanDepth;
    }

    public void setMaxScanDepth(int maxScanDepth) {
        this.maxScanDepth = maxScanDepth;
    }

    public int getMaxFilesPerScan() {
        return maxFilesPerScan;
    }

    public void setMaxFilesPerScan(int maxFilesPerScan) {
        this.maxFilesPerScan = maxFilesPerScan;
    }

    public boolean apiKeyRequired() {
        return apiKey != null && !apiKey.isBlank();
    }

    public List<String> getAllowedCidrs() {
        return allowedCidrs;
    }

    public void setAllowedCidrs(List<String> allowedCidrs) {
        this.allowedCidrs = expandPathRoots(allowedCidrs);
    }

    public int getApiRateLimitPerMinute() {
        return apiRateLimitPerMinute;
    }

    public void setApiRateLimitPerMinute(int apiRateLimitPerMinute) {
        this.apiRateLimitPerMinute = Math.max(0, apiRateLimitPerMinute);
    }

    public boolean isMtlsRequired() {
        return mtlsRequired;
    }

    public void setMtlsRequired(boolean mtlsRequired) {
        this.mtlsRequired = mtlsRequired;
    }

    public List<String> getMtlsAllowedDns() {
        return mtlsAllowedDns;
    }

    public void setMtlsAllowedDns(List<String> mtlsAllowedDns) {
        this.mtlsAllowedDns = expandPathRoots(mtlsAllowedDns);
    }
}
