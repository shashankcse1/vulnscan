package com.vulnscan.engine.compliance;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.stereotype.Component;

import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Stamps framework evidence labels on findings (CISO compliance evidence).
 */
@Component
public class ComplianceTagger {

    public void enrich(FindingDraft draft) {
        if (draft == null) return;
        Set<String> tags = new LinkedHashSet<>();
        if (draft.getComplianceTags() != null) {
            for (String part : draft.getComplianceTags().split("[,;|]")) {
                if (!part.isBlank()) tags.add(part.trim());
            }
        }
        FindingCategory cat = draft.getCategory();
        if (cat != null) {
            switch (cat) {
                case SECRET -> {
                    tags.add("OWASP-A07");
                    tags.add("PCI-DSS-3.4");
                    tags.add("SOC2-CC6.1");
                    tags.add("NIST-PR.DS-1");
                }
                case CVE, SCA -> {
                    tags.add("OWASP-A06");
                    tags.add("NIST-ID.RA-1");
                    tags.add("ISO27001-A.8.8");
                }
                case SAST, DAST -> {
                    tags.add("OWASP-A03");
                    tags.add("PCI-DSS-6.5");
                }
                case MISCONFIG -> {
                    tags.add("CIS");
                    tags.add("SOC2-CC7.1");
                    tags.add("NIST-PR.IP-1");
                }
                case AGENT_GAP -> {
                    tags.add("NIST-DE.CM-1");
                    tags.add("SOC2-CC7.2");
                }
                case ZERO_TRUST -> {
                    tags.add("NIST-PR.AC-1");
                    tags.add("ZERO-TRUST");
                }
                case NETWORK -> {
                    tags.add("CIS");
                    tags.add("NIST-PR.PT-4");
                }
                case LICENSE -> tags.add("ISO27001-A.8.1");
                case CORRELATION -> {
                    tags.add("ATTACK-PATH");
                    tags.add("NIST-ID.RA-5");
                }
                default -> { /* keep existing */ }
            }
        }
        if (draft.getSeverity() == Severity.CRITICAL || draft.getSeverity() == Severity.HIGH) {
            tags.add("BOARD-VISIBLE");
        }
        if (draft.isKev()) {
            tags.add("CISA-KEV");
        }
        String loc = draft.getLocation() == null ? "" : draft.getLocation().toLowerCase(Locale.ROOT);
        if (loc.contains(".tf") || loc.contains("cloudformation") || loc.contains("helm")) {
            tags.add("IAC");
        }
        if (loc.contains("k8s") || loc.contains("kubernetes") || loc.contains("deployment.yaml")) {
            tags.add("CIS-K8S");
        }
        draft.setComplianceTags(tags.stream().collect(Collectors.joining(",")));
    }
}
