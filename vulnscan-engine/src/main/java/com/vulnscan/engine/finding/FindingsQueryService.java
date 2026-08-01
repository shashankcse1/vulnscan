package com.vulnscan.engine.finding;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Predicate;

/**
 * Wave 38 — lightweight findings query language for feed filters.
 * Tokens: severity:CRITICAL category:SECRET status:OPEN kev:true assignee:none|me|name
 * cve:CVE-… epss:&gt;0.5 license:GPL reachable:true qtext (free substring).
 */
@Service
public class FindingsQueryService {

    public record ParsedQuery(List<Predicate<FindingEntity>> predicates, Map<String, String> tokens, String freeText) {
    }

    public ParsedQuery parse(String q) {
        Map<String, String> tokens = new LinkedHashMap<>();
        List<String> free = new ArrayList<>();
        if (q != null && !q.isBlank()) {
            for (String part : q.trim().split("\\s+")) {
                int colon = part.indexOf(':');
                if (colon > 0 && colon < part.length() - 1) {
                    tokens.put(part.substring(0, colon).toLowerCase(Locale.ROOT), part.substring(colon + 1));
                } else {
                    free.add(part);
                }
            }
        }
        List<Predicate<FindingEntity>> preds = new ArrayList<>();
        if (tokens.containsKey("severity")) {
            String v = tokens.get("severity");
            preds.add(f -> f.getSeverity() != null && f.getSeverity().name().equalsIgnoreCase(v));
        }
        if (tokens.containsKey("category")) {
            String v = tokens.get("category");
            preds.add(f -> f.getCategory() != null && f.getCategory().name().equalsIgnoreCase(v));
        }
        if (tokens.containsKey("status")) {
            String v = tokens.get("status");
            preds.add(f -> {
                FindingStatus st = f.getStatus() == null ? FindingStatus.OPEN : f.getStatus();
                return st.name().equalsIgnoreCase(v);
            });
        }
        if (tokens.containsKey("kev")) {
            boolean want = Boolean.parseBoolean(tokens.get("kev"));
            preds.add(f -> f.isKev() == want);
        }
        if (tokens.containsKey("assignee")) {
            String v = tokens.get("assignee");
            if ("none".equalsIgnoreCase(v) || "unassigned".equalsIgnoreCase(v)) {
                preds.add(f -> f.getAssignee() == null || f.getAssignee().isBlank());
            } else {
                preds.add(f -> f.getAssignee() != null && f.getAssignee().equalsIgnoreCase(v));
            }
        }
        if (tokens.containsKey("cve")) {
            String v = tokens.get("cve").toUpperCase(Locale.ROOT);
            preds.add(f -> f.getCveId() != null && f.getCveId().toUpperCase(Locale.ROOT).contains(v));
        }
        if (tokens.containsKey("epss")) {
            String raw = tokens.get("epss");
            preds.add(epssPredicate(raw));
        }
        if (tokens.containsKey("license")) {
            String v = tokens.get("license").toUpperCase(Locale.ROOT);
            preds.add(f -> {
                if (f.getCategory() != FindingCategory.LICENSE) return false;
                String blob = ((f.getTitle() == null ? "" : f.getTitle()) + "|"
                        + (f.getFingerprint() == null ? "" : f.getFingerprint()) + "|"
                        + (f.getSubCategory() == null ? "" : f.getSubCategory())).toUpperCase(Locale.ROOT);
                return blob.contains(v);
            });
        }
        if (tokens.containsKey("reachable")) {
            boolean want = Boolean.parseBoolean(tokens.get("reachable"));
            preds.add(f -> isReachable(f) == want);
        }
        String freeText = String.join(" ", free).trim();
        if (!freeText.isBlank()) {
            String needle = freeText.toLowerCase(Locale.ROOT);
            preds.add(f -> {
                String blob = ((f.getTitle() == null ? "" : f.getTitle()) + " "
                        + (f.getPackageName() == null ? "" : f.getPackageName()) + " "
                        + (f.getLocation() == null ? "" : f.getLocation()) + " "
                        + (f.getCveId() == null ? "" : f.getCveId())).toLowerCase(Locale.ROOT);
                return blob.contains(needle);
            });
        }
        return new ParsedQuery(preds, tokens, freeText);
    }

    public boolean matches(FindingEntity f, ParsedQuery pq) {
        if (pq == null || pq.predicates().isEmpty()) return true;
        for (Predicate<FindingEntity> p : pq.predicates()) {
            if (!p.test(f)) return false;
        }
        return true;
    }

    private static Predicate<FindingEntity> epssPredicate(String raw) {
        try {
            if (raw.startsWith(">=")) {
                double n = Double.parseDouble(raw.substring(2));
                return f -> f.getEpss() != null && f.getEpss() >= n;
            }
            if (raw.startsWith(">")) {
                double n = Double.parseDouble(raw.substring(1));
                return f -> f.getEpss() != null && f.getEpss() > n;
            }
            if (raw.startsWith("<=")) {
                double n = Double.parseDouble(raw.substring(2));
                return f -> f.getEpss() != null && f.getEpss() <= n;
            }
            if (raw.startsWith("<")) {
                double n = Double.parseDouble(raw.substring(1));
                return f -> f.getEpss() != null && f.getEpss() < n;
            }
            double n = Double.parseDouble(raw);
            return f -> f.getEpss() != null && Math.abs(f.getEpss() - n) < 0.0001;
        } catch (Exception e) {
            return f -> true;
        }
    }

    private static boolean isReachable(FindingEntity f) {
        String blob = ((f.getComplianceTags() == null ? "" : f.getComplianceTags()) + "|"
                + (f.getSubCategory() == null ? "" : f.getSubCategory())).toUpperCase(Locale.ROOT);
        return blob.contains("REACHABLE");
    }
}
