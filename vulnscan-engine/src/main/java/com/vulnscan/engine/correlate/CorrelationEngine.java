package com.vulnscan.engine.correlate;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Component
public class CorrelationEngine {

    private final ThreatIntelService threatIntel;
    private final AttackPathGraph attackPathGraph;
    private final CorrelationRuleLoader ruleLoader;

    public CorrelationEngine(ThreatIntelService threatIntel,
                             AttackPathGraph attackPathGraph,
                             CorrelationRuleLoader ruleLoader) {
        this.threatIntel = threatIntel;
        this.attackPathGraph = attackPathGraph;
        this.ruleLoader = ruleLoader;
    }

    public List<FindingDraft> correlate(List<FindingDraft> findings) {
        List<FindingDraft> extra = new ArrayList<>();
        Map<String, Boolean> flags = computeFlags(findings);

        List<CorrelationRuleLoader.Rule> rules = ruleLoader.rules();
        if (rules.isEmpty()) {
            // Fallback if YAML missing on classpath
            applyBuiltinFallback(flags, extra);
        } else {
            for (CorrelationRuleLoader.Rule rule : rules) {
                if (ruleLoader.matches(rule, flags)) {
                    extra.add(toxic(rule.title(), rule.description(), rule.id()));
                }
            }
        }
        // Asset-scoped toxic combos (Wiz-style per-resource, not scan-global only)
        extra.addAll(assetScopedToxicCombos(findings));

        for (FindingDraft f : findings) {
            if (f.getCveId() == null) continue;
            if (threatIntel.isKev(f.getCveId())) {
                f.setKev(true);
                if (f.getEpss() == null) {
                    Double epss = threatIntel.epss(f.getCveId());
                    f.setEpss(epss != null ? epss : 0.9);
                }
            } else if (f.getEpss() == null) {
                Double epss = threatIntel.epss(f.getCveId());
                if (epss != null) f.setEpss(epss);
            }
        }

        AttackPathGraph.Graph graph = attackPathGraph.build(findings);
        extra.addAll(attackPathGraph.toFindings(graph));
        return extra;
    }

    public AttackPathGraph.Graph attackPaths(List<FindingDraft> findings) {
        return attackPathGraph.build(findings);
    }

    public Map<String, Boolean> computeFlags(List<FindingDraft> findings) {
        Map<String, Boolean> flags = new LinkedHashMap<>();
        flags.put("publicExposure", findings.stream().anyMatch(f ->
                f.getExposure() == Exposure.PUBLIC
                        || (f.getCategory() == FindingCategory.NETWORK && f.getSeverity() != null
                        && f.getSeverity().ordinal() <= Severity.HIGH.ordinal())
                        || (f.getTitle() != null && f.getTitle().toLowerCase(Locale.ROOT).contains("loadbalancer"))
                        || (f.getSubCategory() != null && f.getSubCategory().contains("PUBLIC"))));
        flags.put("criticalCve", findings.stream().anyMatch(f ->
                f.getSeverity() == Severity.CRITICAL
                        && (f.getCategory() == FindingCategory.CVE || f.getCategory() == FindingCategory.SCA)));
        flags.put("highCve", findings.stream().anyMatch(f ->
                f.getSeverity() == Severity.HIGH
                        && (f.getCategory() == FindingCategory.CVE || f.getCategory() == FindingCategory.SCA)));
        flags.put("agentMissing", findings.stream().anyMatch(f ->
                f.getCategory() == FindingCategory.AGENT_GAP
                        && ("AGENT_MISSING".equals(f.getSubCategory())
                        || "EDR_MISSING".equals(f.getSubCategory()))));
        flags.put("unprotectedApi", findings.stream().anyMatch(f ->
                f.getCategory() == FindingCategory.ZERO_TRUST
                        && (f.getSubCategory() != null && f.getSubCategory().contains("UNPROTECTED"))));
        flags.put("secret", findings.stream().anyMatch(f -> f.getCategory() == FindingCategory.SECRET));
        flags.put("edrAlert", findings.stream().anyMatch(f ->
                f.getCategory() == FindingCategory.AGENT_GAP
                        && f.getSubCategory() != null && f.getSubCategory().startsWith("EDR_")));
        flags.put("falcoAlert", findings.stream().anyMatch(f ->
                "FALCO_ALERT".equals(f.getSubCategory())
                        || (f.getRawTool() != null && f.getRawTool().toLowerCase(Locale.ROOT).contains("falco"))
                        || (f.getTitle() != null && f.getTitle().toLowerCase(Locale.ROOT).contains("falco"))
                        || (f.getEngineUsed() != null && f.getEngineUsed().toLowerCase(Locale.ROOT).contains("falco"))));
        flags.put("iamWildcard", findings.stream().anyMatch(f ->
                f.getSubCategory() != null && (f.getSubCategory().contains("IAM_WILDCARD")
                        || f.getSubCategory().contains("IAM_ADMIN")
                        || f.getSubCategory().contains("CIEM"))));
        flags.put("openSg", findings.stream().anyMatch(f ->
                f.getSubCategory() != null && (f.getSubCategory().contains("OPEN_SG")
                        || f.getSubCategory().contains("OPEN_NSG"))
                        || (f.getTitle() != null && f.getTitle().toLowerCase(Locale.ROOT).contains("0.0.0.0/0"))));
        flags.put("publicDb", findings.stream().anyMatch(f ->
                f.getSubCategory() != null && f.getSubCategory().contains("PUBLIC_DB")
                        || (f.getTitle() != null && f.getTitle().toLowerCase(Locale.ROOT).contains("public")
                        && (f.getTitle().toLowerCase(Locale.ROOT).contains("rds")
                        || f.getTitle().toLowerCase(Locale.ROOT).contains("sql")
                        || f.getTitle().toLowerCase(Locale.ROOT).contains("database")))));
        flags.put("kev", findings.stream().anyMatch(f -> f.isKev()
                || (f.getCveId() != null && threatIntel.isKev(f.getCveId()))));
        flags.put("cleartext", findings.stream().anyMatch(f ->
                f.getTitle() != null && f.getTitle().toLowerCase(Locale.ROOT).contains("cleartext")));
        flags.put("publicData", findings.stream().anyMatch(f ->
                f.getSubCategory() != null && f.getSubCategory().contains("DSPM")
                        || (f.getTitle() != null && (f.getTitle().toLowerCase(Locale.ROOT).contains("public")
                        && (f.getTitle().toLowerCase(Locale.ROOT).contains("bucket")
                        || f.getTitle().toLowerCase(Locale.ROOT).contains("storage")
                        || f.getTitle().toLowerCase(Locale.ROOT).contains("blob"))))));
        flags.put("agentlessCritical", findings.stream().anyMatch(f ->
                f.getSeverity() == Severity.CRITICAL
                        && f.getSubCategory() != null && f.getSubCategory().contains("AGENTLESS")));
        flags.put("publicCompute", findings.stream().anyMatch(f ->
                Boolean.TRUE.equals(flags.get("publicExposure"))
                        && f.getTitle() != null
                        && (f.getTitle().toLowerCase(Locale.ROOT).contains("ec2")
                        || f.getTitle().toLowerCase(Locale.ROOT).contains("vm")
                        || f.getTitle().toLowerCase(Locale.ROOT).contains("instance"))));
        return flags;
    }

    private void applyBuiltinFallback(Map<String, Boolean> flags, List<FindingDraft> extra) {
        if (flag(flags, "publicExposure") && flag(flags, "criticalCve") && flag(flags, "agentMissing")) {
            extra.add(toxic("Public exposure + critical CVE + missing security agent",
                    "Toxic combination: internet-facing risk without runtime agent coverage.",
                    "public|critical-cve|agent-missing"));
        }
        if (flag(flags, "unprotectedApi") && flag(flags, "secret")) {
            extra.add(toxic("Unprotected API + secret exposure",
                    "Open API surface combined with leaked credentials increases account takeover risk.",
                    "unprotected-api|secret"));
        }
        if (flag(flags, "publicExposure") && flag(flags, "unprotectedApi")) {
            extra.add(toxic("Public edge + unprotected API operations",
                    "Externally reachable APIs without auth violate Zero Trust explicit verification.",
                    "public|unprotected-api"));
        }
        if (flag(flags, "falcoAlert") && flag(flags, "publicExposure")) {
            extra.add(toxic("Falco runtime alert on public exposure",
                    "Open-source Falco high or critical alert correlated with internet-facing risk.",
                    "falco-public"));
        }
        if (flag(flags, "falcoAlert") && flag(flags, "agentMissing")) {
            extra.add(toxic("Falco alert plus missing EDR or security agent",
                    "Runtime detection without agent coverage increases blind-spot risk.",
                    "falco-agent-missing"));
        }
    }

    private static boolean flag(Map<String, Boolean> flags, String k) {
        return Boolean.TRUE.equals(flags.get(k));
    }

    private List<FindingDraft> assetScopedToxicCombos(List<FindingDraft> findings) {
        Map<String, List<FindingDraft>> byAsset = new LinkedHashMap<>();
        for (FindingDraft f : findings) {
            String key = assetKey(f);
            if (key == null) continue;
            byAsset.computeIfAbsent(key, k -> new ArrayList<>()).add(f);
        }
        List<FindingDraft> out = new ArrayList<>();
        for (Map.Entry<String, List<FindingDraft>> e : byAsset.entrySet()) {
            List<FindingDraft> group = e.getValue();
            if (group.size() < 2) continue;
            Map<String, Boolean> local = computeFlags(group);
            boolean pub = flag(local, "publicExposure") || flag(local, "publicData") || flag(local, "publicDb")
                    || flag(local, "publicCompute");
            boolean crit = flag(local, "criticalCve") || flag(local, "kev");
            boolean agent = flag(local, "agentMissing");
            boolean iam = flag(local, "iamWildcard");
            boolean openSg = flag(local, "openSg");
            if (pub && crit && agent) {
                out.add(toxicAsset("Asset toxic: public + critical CVE + no agent — " + e.getKey(),
                        "Per-asset toxic combination on " + e.getKey(),
                        "asset|pub|cve|agent|" + e.getKey(), e.getKey()));
            } else if (pub && iam) {
                out.add(toxicAsset("Asset toxic: public resource + over-privileged IAM — " + e.getKey(),
                        "Identity wildcards correlate with public exposure on " + e.getKey(),
                        "asset|pub|iam|" + e.getKey(), e.getKey()));
            } else if (pub && openSg) {
                out.add(toxicAsset("Asset toxic: public + open security group — " + e.getKey(),
                        "Internet path via open SG on " + e.getKey(),
                        "asset|pub|sg|" + e.getKey(), e.getKey()));
            } else if (flag(local, "publicData") && flag(local, "secret")) {
                out.add(toxicAsset("Asset toxic: public data + secret — " + e.getKey(),
                        "DSPM public data correlated with secret exposure near " + e.getKey(),
                        "asset|dspm|secret|" + e.getKey(), e.getKey()));
            }
            if (out.size() >= 25) break;
        }
        return out;
    }

    private static String assetKey(FindingDraft f) {
        String loc = f.getLocation();
        if (loc != null && !loc.isBlank()) {
            String l = loc.toLowerCase(Locale.ROOT);
            // strip line numbers
            int colon = l.lastIndexOf(':');
            if (colon > 0 && l.substring(colon + 1).chars().allMatch(Character::isDigit)) {
                l = l.substring(0, colon);
            }
            if (l.length() >= 4) return l.length() > 120 ? l.substring(0, 120) : l;
        }
        String title = f.getTitle() == null ? "" : f.getTitle().toLowerCase(Locale.ROOT);
        for (String token : List.of("i-", "s3://", "arn:aws:", "sg-", "db-", "elb")) {
            int idx = title.indexOf(token);
            if (idx >= 0) {
                String rest = title.substring(idx);
                int end = rest.indexOf(' ');
                return end > 0 ? rest.substring(0, end) : rest;
            }
        }
        return null;
    }

    private FindingDraft toxic(String title, String description, String stableKey) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(description)
                .setSeverity(Severity.CRITICAL)
                .setCategory(FindingCategory.CORRELATION)
                .setSubCategory("TOXIC_COMBO")
                .setExposure(Exposure.PUBLIC)
                .setComplianceTags("CNAPP|WIZ_LITE|TOXIC_COMBO")
                .setRemediation("Prioritize remediation of correlated controls before isolated low-risk items.")
                .setEngineUsed("builtin-correlate@0.5")
                .setRawTool("builtin-correlate")
                .setFingerprint("corr|" + stableKey);
    }

    private FindingDraft toxicAsset(String title, String description, String stableKey, String location) {
        return toxic(title, description, stableKey)
                .setLocation(location)
                .setComplianceTags("CNAPP|WIZ|TOXIC_COMBO|ASSET_SCOPED")
                .setEngineUsed("builtin-correlate@0.6");
    }
}
