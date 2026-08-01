package com.vulnscan.engine.security;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.ScanRequest;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Set;

@Component
public class TargetValidator {

    private static final Set<String> BLOCKED_HOSTS = Set.of(
            "metadata.google.internal",
            "metadata",
            "kubernetes.default",
            "kubernetes.default.svc"
    );

    private final SecurityProperties securityProperties;

    public TargetValidator(SecurityProperties securityProperties) {
        this.securityProperties = securityProperties;
    }

    public void validate(ScanTargetType type, ScanRequest request) {
        String target = request.target();
        if (target == null || target.isBlank()) {
            throw new SecurityException("Scan target must not be empty");
        }
        if (target.contains("\0") || target.contains("..")) {
            // Allow .. only after normalization for paths; reject raw traversal tokens in URLs/hosts
            if (isRemoteType(type) || target.startsWith("http")) {
                throw new SecurityException("Target contains illegal characters");
            }
        }

        switch (type) {
            case WEB_APP -> validateHttpTarget(request);
            case NETWORK -> validateNetworkTarget(request);
            case API, CODE, SECRETS, IAC, LICENSE, REPOSITORY, AGENT_GAP, ZERO_TRUST, SBOM, IMPORT,
                 FIRMWARE, MOBILE, IAST ->
                    validatePathTarget(target);
            case CLOUD_ZT, CLOUD_INVENTORY, CIEM, AGENTLESS, IMAGE_AGENTLESS, SNAPSHOT_AGENTLESS, DSPM ->
                    validateCloudZtTarget(request);
            case CONTAINER, REGISTRY, PROVENANCE -> validateImageRef(target);
            case KUBERNETES -> validateKubernetesTarget(target);
        }
        // Live API baseUrl (optional) must pass HTTP ownership + SSRF checks
        if (type == ScanTargetType.API) {
            String baseUrl = request.option("baseUrl", "");
            if (!baseUrl.isBlank()) {
                validateHttpTarget(new ScanRequest(request.scanId(), baseUrl, request.options()));
            }
        }
    }

    private boolean isRemoteType(ScanTargetType type) {
        return type == ScanTargetType.WEB_APP || type == ScanTargetType.NETWORK
                || type == ScanTargetType.CLOUD_ZT || type == ScanTargetType.CLOUD_INVENTORY
                || type == ScanTargetType.CIEM || type == ScanTargetType.AGENTLESS
                || type == ScanTargetType.IMAGE_AGENTLESS || type == ScanTargetType.SNAPSHOT_AGENTLESS
                || type == ScanTargetType.DSPM;
    }

    private void validateCloudZtTarget(ScanRequest request) {
        String target = request.target().trim();
        String lower = target.toLowerCase(Locale.ROOT);
        String provider = request.option("provider", "").toLowerCase(Locale.ROOT);
        boolean live = lower.equals("aws") || lower.startsWith("aws:") || lower.startsWith("aws://")
                || lower.equals("azure") || lower.startsWith("azure:")
                || lower.equals("gcp") || lower.startsWith("gcp:")
                || provider.equals("aws") || provider.equals("azure") || provider.equals("gcp");
        if (live) {
            // Live cloud account queries are remote — require explicit authorization attestation
            requireOwnership(request);
            return;
        }
        validatePathTarget(target);
    }

    private void validateHttpTarget(ScanRequest request) {
        requireOwnership(request);
        URI uri;
        try {
            uri = URI.create(request.target());
        } catch (Exception e) {
            throw new SecurityException("Invalid URL target");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw new SecurityException("Only http/https targets are allowed for web/API scans");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new SecurityException("URL must include a host");
        }
        denyDangerousHost(host);
    }

    private void validateNetworkTarget(ScanRequest request) {
        requireOwnership(request);
        String host = request.target().trim();
        if (host.contains("/") && !host.matches("^\\d{1,3}(\\.\\d{1,3}){3}/\\d{1,2}$")) {
            // single host only in v1 for safety (no wide CIDR sweeps)
            throw new SecurityException("NETWORK scans accept a single hostname/IP only (no CIDR sweeps)");
        }
        if (host.contains("/")) {
            throw new SecurityException("CIDR network sweeps are disabled for safety");
        }
        denyDangerousHost(host);
    }

    private void requireOwnership(ScanRequest request) {
        if (securityProperties.isRequireOwnedTargetAttestation()
                && !request.flag("ownedTarget", false)
                && !request.flag("owned", false)) {
            throw new SecurityException(
                    "Remote scans require options.ownedTarget=true confirming you are authorized to test the target");
        }
    }

    private void denyDangerousHost(String host) {
        String h = host.toLowerCase(Locale.ROOT);
        if (BLOCKED_HOSTS.contains(h) || h.endsWith(".internal") || h.equals("localhost")
                || h.equals("127.0.0.1") || h.equals("0.0.0.0") || h.equals("::1")) {
            if (!securityProperties.isAllowPrivateTargets()) {
                throw new SecurityException("Target host is blocked (localhost/metadata/internal): " + host);
            }
        }
        if ("169.254.169.254".equals(h) || h.startsWith("169.254.")) {
            throw new SecurityException("Cloud metadata endpoints are never allowed as scan targets");
        }
        if (securityProperties.isBlockPrivateTargets() && !securityProperties.isAllowPrivateTargets()) {
            try {
                InetAddress addr = InetAddress.getByName(host);
                if (addr.isAnyLocalAddress() || addr.isLoopbackAddress() || addr.isLinkLocalAddress()
                        || addr.isSiteLocalAddress() || addr.isMulticastAddress()) {
                    throw new SecurityException("Private/link-local address scanning is disabled: " + host);
                }
            } catch (SecurityException e) {
                throw e;
            } catch (Exception e) {
                // DNS failure — do not proceed to avoid SSRF via redirect tricks later
                throw new SecurityException("Unable to resolve host for security validation: " + host);
            }
        }
    }

    private void validatePathTarget(String target) {
        Path path;
        try {
            path = Path.of(target).toAbsolutePath().normalize();
        } catch (Exception e) {
            throw new SecurityException("Invalid filesystem path");
        }
        if (!Files.exists(path)) {
            throw new SecurityException("Path does not exist: " + path);
        }
        String abs = path.toString();
        var roots = securityProperties.getAllowedPathRoots();
        if (roots != null && !roots.isEmpty()) {
            boolean allowed = roots.stream()
                    .map(r -> Path.of(r).toAbsolutePath().normalize().toString())
                    .anyMatch(abs::startsWith);
            if (!allowed) {
                throw new SecurityException("Path is outside allowedPathRoots: " + path);
            }
        }
        // Reject obvious sensitive system paths
        String lower = abs.toLowerCase(Locale.ROOT);
        if (lower.startsWith("/etc/") || lower.startsWith("/proc/") || lower.startsWith("/sys/")
                || lower.contains("/.ssh/") || lower.endsWith("/.ssh")) {
            throw new SecurityException("Scanning sensitive system paths is not allowed");
        }
    }

    private void validateImageRef(String target) {
        String t = target.trim();
        if (t.startsWith("-") || t.contains(" ") || t.contains("\n") || t.contains(";")) {
            throw new SecurityException("Invalid image/registry reference");
        }
        if (t.startsWith("http://") || t.startsWith("https://")) {
            throw new SecurityException("Use registry/image references, not raw URLs, for container scans");
        }
    }

    private void validateKubernetesTarget(String target) {
        // Allow kube context name OR a local manifests directory
        Path asPath = Path.of(target);
        if (Files.exists(asPath)) {
            validatePathTarget(target);
            return;
        }
        if (!target.matches("^[A-Za-z0-9._@:/-]+$")) {
            throw new SecurityException("Invalid Kubernetes context/target");
        }
    }
}
