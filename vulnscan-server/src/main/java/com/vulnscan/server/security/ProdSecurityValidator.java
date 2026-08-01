package com.vulnscan.server.security;

import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.security.SecurityProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Fail-fast production hardening: auth + filesystem scan roots required.
 */
@Component
@Profile("prod")
public class ProdSecurityValidator implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(ProdSecurityValidator.class);

    private final SecurityProperties securityProperties;
    private final VulnScanProperties vulnScanProperties;

    public ProdSecurityValidator(SecurityProperties securityProperties,
                                 VulnScanProperties vulnScanProperties) {
        this.securityProperties = securityProperties;
        this.vulnScanProperties = vulnScanProperties;
    }

    @Override
    public void run(ApplicationArguments args) {
        List<String> roots = securityProperties.getAllowedPathRoots() == null
                ? List.of()
                : securityProperties.getAllowedPathRoots().stream()
                .filter(r -> r != null && !r.isBlank())
                .map(String::trim)
                .toList();
        if (roots.isEmpty()) {
            throw new IllegalStateException(
                    "Production requires non-empty vulnscan.security.allowed-path-roots "
                            + "(set VULNSCAN_ALLOWED_PATHS, e.g. /var/lib/vulnscan/workspaces)");
        }

        String apiKey = securityProperties.getApiKey() == null ? "" : securityProperties.getApiKey().trim();
        VulnScanProperties.Auth auth = vulnScanProperties.getAuth() == null
                ? new VulnScanProperties.Auth() : vulnScanProperties.getAuth();
        String oidc = auth.getOidcIssuer() == null ? "" : auth.getOidcIssuer().trim();
        String samlCert = auth.getSamlCertPem() == null ? "" : auth.getSamlCertPem().trim();
        if (auth.isSamlAllowUnsigned()) {
            throw new IllegalStateException(
                    "Production forbids VULNSCAN_SAML_ALLOW_UNSIGNED=true — set VULNSCAN_SAML_CERT_PEM "
                            + "or use OIDC / API key");
        }
        boolean samlOk = !samlCert.isBlank();
        if (apiKey.isBlank() && oidc.isBlank() && !samlOk) {
            throw new IllegalStateException(
                    "Production requires authentication: set VULNSCAN_API_KEY and/or "
                            + "VULNSCAN_OIDC_ISSUER (or VULNSCAN_SAML_CERT_PEM)");
        }
        if (apiKey.isBlank()) {
            log.warn("VULNSCAN_API_KEY is empty — relying on OIDC/SAML only");
        }
        // Wave 33 — enterprise trust soft checks (warn, do not fail-closed)
        if (securityProperties.getAllowedCidrs() == null || securityProperties.getAllowedCidrs().isEmpty()) {
            log.warn("VULNSCAN_ALLOWED_CIDRS unset — API reachable from any client IP (set CIDR allowlist for VPC lockdown)");
        }
        String whSecret = System.getenv().getOrDefault("VULNSCAN_WEBHOOK_SECRET", "");
        if (whSecret.isBlank() && vulnScanProperties.getWebhook() != null
                && (vulnScanProperties.getWebhook().getSecret() == null
                || vulnScanProperties.getWebhook().getSecret().isBlank())) {
            String whUrl = System.getenv().getOrDefault("VULNSCAN_WEBHOOK_URL", "");
            if (whUrl.isBlank() && vulnScanProperties.getWebhook() != null) {
                whUrl = vulnScanProperties.getWebhook().getUrl() == null ? "" : vulnScanProperties.getWebhook().getUrl();
            }
            if (!whUrl.isBlank()) {
                log.warn("Outbound webhook configured without VULNSCAN_WEBHOOK_SECRET — deliveries unsigned");
            }
        }
        if (vulnScanProperties.getSuppressions() == null || !vulnScanProperties.getSuppressions().isRequireApproval()) {
            log.warn("vulnscan.suppressions.require-approval=false — risk acceptance is single-control (set true for maker-checker)");
        }
        if (!securityProperties.isMtlsRequired()) {
            log.warn("VULNSCAN_MTLS_REQUIRED=false — API does not require client certificates (enable for ingress mTLS)");
        }
        log.info("Prod security OK: pathRoots={} apiKey={} oidc={} samlCert={} cidrs={} rateLimit={} mtls={}",
                roots.size(), !apiKey.isBlank(), !oidc.isBlank(), samlOk,
                securityProperties.getAllowedCidrs() == null ? 0 : securityProperties.getAllowedCidrs().size(),
                securityProperties.getApiRateLimitPerMinute(),
                securityProperties.isMtlsRequired());
    }
}
