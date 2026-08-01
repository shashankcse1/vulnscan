package com.vulnscan.engine.policy;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Component
public class QualityGateEvaluator {

    public record GateResult(boolean passed, List<String> violations) {
    }

    public record GateOptions(Severity failAtOrAbove,
                              Set<FindingCategory> failCategories,
                              int maxCritical,
                              boolean blockUnsignedImages) {
        public static GateOptions releaseDefault() {
            return new GateOptions(Severity.CRITICAL,
                    EnumSet.of(FindingCategory.SECRET, FindingCategory.MALICIOUS_PACKAGE),
                    0, false);
        }
    }

    public GateResult evaluate(List<FindingEntity> findings, Severity failAtOrAbove,
                               Set<FindingCategory> failCategories, int maxCritical) {
        return evaluate(findings, new GateOptions(failAtOrAbove, failCategories, maxCritical, false));
    }

    public GateResult evaluate(List<FindingEntity> findings, GateOptions options) {
        GateOptions opts = options == null ? GateOptions.releaseDefault() : options;
        List<String> violations = new ArrayList<>();
        long critical = findings.stream().filter(f -> f.getSeverity() == Severity.CRITICAL).count();
        if (critical > opts.maxCritical()) {
            violations.add("Critical findings " + critical + " exceed max " + opts.maxCritical());
        }
        for (FindingEntity f : findings) {
            if (opts.failCategories().contains(f.getCategory())) {
                violations.add("Forbidden category " + f.getCategory() + ": " + f.getTitle());
            }
            if (severityOrdinal(f.getSeverity()) >= severityOrdinal(opts.failAtOrAbove())
                    && f.getCategory() != FindingCategory.INFO) {
                violations.add(f.getSeverity() + " finding: " + f.getTitle());
            }
            if (opts.blockUnsignedImages() && isUnsignedImage(f)) {
                violations.add("Unsigned image blocked: " + f.getTitle()
                        + (f.getLocation() == null ? "" : " @ " + f.getLocation()));
            }
        }
        return new GateResult(violations.isEmpty(), violations);
    }

    public GateResult defaultReleaseGate(List<FindingEntity> findings) {
        return evaluate(findings, GateOptions.releaseDefault());
    }

    public GateResult defaultReleaseGate(List<FindingEntity> findings, boolean blockUnsignedImages) {
        GateOptions base = GateOptions.releaseDefault();
        return evaluate(findings, new GateOptions(base.failAtOrAbove(), base.failCategories(),
                base.maxCritical(), blockUnsignedImages));
    }

    static boolean isUnsignedImage(FindingEntity f) {
        if (f == null || f.getCategory() != FindingCategory.PROVENANCE) return false;
        String sub = f.getSubCategory() == null ? "" : f.getSubCategory().toUpperCase(Locale.ROOT);
        if (sub.contains("UNSIGNED") || sub.contains("INVALID")) return true;
        String title = f.getTitle() == null ? "" : f.getTitle().toLowerCase(Locale.ROOT);
        return title.contains("unsigned")
                || title.contains("signature verification failed")
                || title.contains("signature not verified");
    }

    private int severityOrdinal(Severity severity) {
        return switch (severity) {
            case CRITICAL -> 4;
            case HIGH -> 3;
            case MEDIUM -> 2;
            case LOW -> 1;
            case INFO -> 0;
        };
    }
}
