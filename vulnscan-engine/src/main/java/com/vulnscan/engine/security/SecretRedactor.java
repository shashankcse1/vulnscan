package com.vulnscan.engine.security;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.regex.Pattern;

@Component
public class SecretRedactor {

    private static final Pattern SECRETISH = Pattern.compile(
            "(?i)(password|secret|token|api[_-]?key|authorization|bearer)\\s*[=:]\\s*\\S+");

    private final SecurityProperties securityProperties;

    public SecretRedactor(SecurityProperties securityProperties) {
        this.securityProperties = securityProperties;
    }

    public void apply(List<FindingDraft> findings) {
        if (!securityProperties.isForceSecretRedaction() || findings == null) {
            return;
        }
        for (FindingDraft f : findings) {
            if (f.getCategory() == FindingCategory.SECRET || containsSecretish(f.getRawEvidence())
                    || containsSecretish(f.getDescription())) {
                f.setRedacted(true);
                f.setRawEvidence(redact(f.getRawEvidence()));
                if (f.getDescription() != null) {
                    f.setDescription(SECRETISH.matcher(f.getDescription()).replaceAll("$1=***REDACTED***"));
                }
                // Never keep full matches in title either
                if (f.getTitle() != null && f.getTitle().length() > 120) {
                    f.setTitle(f.getTitle().substring(0, 120) + "…");
                }
            }
        }
    }

    private boolean containsSecretish(String value) {
        return value != null && SECRETISH.matcher(value).find();
    }

    public static String redact(String value) {
        if (value == null || value.isBlank()) {
            return "***REDACTED***";
        }
        String v = value.trim();
        if (v.length() <= 8) {
            return "***REDACTED***";
        }
        return v.substring(0, Math.min(4, v.length())) + "…***REDACTED***";
    }
}
