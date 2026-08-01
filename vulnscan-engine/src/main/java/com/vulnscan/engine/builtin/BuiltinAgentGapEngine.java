package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.agent.AgentPolicyService;
import com.vulnscan.engine.external.ProcessRunner;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Stream;

/**
 * Agent gap/issue analyzer for Kubernetes / agent inventory trees.
 * Does not invent missing-agent CRITICAL findings for unrelated source trees
 * unless {@code requireBaselineAgents=true} is set on the scan request options
 * (passed via analyze(..., requireBaseline)).
 * Live mode: {@link #analyzeLiveCluster} uses kubectl DaemonSet inventory.
 * When an {@link AgentPolicyService.AgentCoveragePolicy} is supplied, required agent ids are
 * driven by the pack instead of the hardcoded Falco/OTel fallback.
 */
@Component
public class BuiltinAgentGapEngine {

    /** Fallback baseline used when no policy pack is available (keeps prior built-in behavior). */
    private static final List<AgentPolicyService.AgentRequirement> FALLBACK_AGENTS = List.of(
            new AgentPolicyService.AgentRequirement("falco", "Falco", "CLUSTER", true, "",
                    "CRITICAL", "", List.of()),
            new AgentPolicyService.AgentRequirement("otel-collector", "OTel collector", "CLUSTER", true, "",
                    "HIGH", "", List.of())
    );

    public List<FindingDraft> analyze(String target, Path policyOrManifestRoot) {
        return analyze(target, policyOrManifestRoot, false);
    }

    public List<FindingDraft> analyze(String target, Path policyOrManifestRoot, boolean requireBaselineAgents) {
        return analyze(target, policyOrManifestRoot, requireBaselineAgents, null, true, true, true);
    }

    public List<FindingDraft> analyze(String target, Path policyOrManifestRoot, boolean requireBaselineAgents,
                                      AgentPolicyService.AgentCoveragePolicy pack,
                                      boolean includeAiAgents, boolean checkHealth, boolean checkGaps) {
        List<FindingDraft> findings = new ArrayList<>();
        Path root = policyOrManifestRoot != null ? policyOrManifestRoot : Path.of(target);
        List<AgentPolicyService.AgentRequirement> requiredAgents = pack != null ? pack.agents() : FALLBACK_AGENTS;

        Map<String, Boolean> seen = new LinkedHashMap<>();
        Map<String, Boolean> unhealthySeen = new LinkedHashMap<>();
        for (AgentPolicyService.AgentRequirement a : requiredAgents) {
            seen.put(a.id().toLowerCase(Locale.ROOT), false);
            unhealthySeen.put(a.id().toLowerCase(Locale.ROOT), false);
        }
        boolean k8sInventory = false;
        boolean anyNetworkPolicyOrEgress = false;
        int filesScanned = 0;
        List<AiFileMatch> aiMatches = new ArrayList<>();

        if (Files.exists(root)) {
            try (Stream<Path> walk = Files.walk(root)) {
                List<Path> files = walk.filter(Files::isRegularFile).limit(2000).toList();
                for (Path file : files) {
                    filesScanned++;
                    String content = Files.readString(file).toLowerCase(Locale.ROOT);
                    String rel = root.relativize(file).toString();
                    if (looksLikeK8s(content)) {
                        k8sInventory = true;
                    }
                    boolean isWorkloadManifest = content.contains("kind: daemonset") || content.contains("kind:daemonset")
                            || content.contains("kind: deployment") || content.contains("kind:deployment");
                    for (AgentPolicyService.AgentRequirement a : requiredAgents) {
                        String id = a.id().toLowerCase(Locale.ROOT);
                        if (id.isBlank()) continue;
                        if (content.contains(id) && isWorkloadManifest) {
                            seen.put(id, true);
                            if (content.contains("crashloopbackoff") || content.contains("replicas: 0")) {
                                unhealthySeen.put(id, true);
                                if (checkHealth) {
                                    findings.add(gap((a.displayName() == null || a.displayName().isBlank()
                                                    ? a.id() : a.displayName()) + " unhealthy",
                                            "AGENT_UNHEALTHY", severityOf(a.severityIfMissing(), Severity.CRITICAL), rel,
                                            "Investigate CrashLoop / scale DaemonSet or Deployment for " + a.id()));
                                }
                            }
                        }
                    }
                    if (content.contains("kind: networkpolicy") || content.contains("kind:networkpolicy")
                            || content.contains("egress")) {
                        anyNetworkPolicyOrEgress = true;
                    }
                    if (looksLikeAiAgent(content)) {
                        aiMatches.add(new AiFileMatch(rel, content));
                    }
                }
            } catch (Exception e) {
                findings.add(gap("Agent inventory incomplete", "AGENT_PARTIAL", Severity.INFO, target, e.getMessage()));
            }
        }

        boolean enforceBaseline = requireBaselineAgents || k8sInventory;
        if (checkGaps) {
            if (enforceBaseline) {
                for (AgentPolicyService.AgentRequirement a : requiredAgents) {
                    String id = a.id().toLowerCase(Locale.ROOT);
                    if (id.isBlank()) continue;
                    String display = a.displayName() == null || a.displayName().isBlank() ? a.id() : a.displayName();
                    if (!Boolean.TRUE.equals(seen.get(id))) {
                        findings.add(gap("Security agent missing: " + display, "AGENT_MISSING",
                                severityOf(a.severityIfMissing(), Severity.HIGH), target,
                                "Deploy " + display + " per " + (pack != null ? pack.name() : "production-baseline") + " policy"));
                    } else if (checkHealth && !Boolean.TRUE.equals(unhealthySeen.get(id))) {
                        findings.add(gap(display + " present and no unhealthy signals in manifests", "AGENT_OK",
                                Severity.INFO, target, "Continue monitoring " + display + " runtime readiness in-cluster"));
                    }
                }
            } else {
                findings.add(gap("Agent baseline not evaluated", "AGENT_SKIPPED", Severity.INFO, target,
                        "No Kubernetes inventory detected (filesScanned=" + filesScanned
                                + "). Pass options.requireBaselineAgents=true or scan a manifests/cluster inventory path."));
            }
        }

        if (includeAiAgents) {
            for (AiFileMatch m : aiMatches) {
                findings.addAll(aiPostureFindings(m.rel(), m.content(), anyNetworkPolicyOrEgress));
            }
        }

        return findings;
    }

    private List<FindingDraft> aiPostureFindings(String rel, String content, boolean anyNetworkPolicyOrEgress) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!content.contains("authorization") && !content.contains("authn")) {
            findings.add(gap("AI agent endpoint may lack auth", "AI_AGENT_POSTURE", Severity.CRITICAL, rel,
                    "Require authentication on agent API"));
        }
        if (content.contains("shell") && content.contains("tools")) {
            findings.add(gap("AI agent allows shell tools", "AI_AGENT_POSTURE", Severity.HIGH, rel,
                    "Restrict tool allow-list"));
        }
        boolean plaintextSecretLike = content.contains("value:") && !content.contains("valuefrom:")
                && (content.contains("api_key") || content.contains("apikey") || content.contains("api-key")
                || content.contains("secret") || content.contains("password") || content.contains("token"));
        if (plaintextSecretLike) {
            findings.add(gap("AI agent may have plaintext secrets in env", "AI_AGENT_POSTURE", Severity.CRITICAL, rel,
                    "Move credentials to a Secret + valueFrom/secretKeyRef; rotate any exposed values"));
        }
        if (!anyNetworkPolicyOrEgress) {
            findings.add(gap("AI agent has no NetworkPolicy/egress control evidence", "AI_AGENT_POSTURE",
                    Severity.MEDIUM, rel,
                    "Add an egress NetworkPolicy restricting the agent to approved model/tool endpoints"));
        }
        boolean rateLimited = content.contains("ratelimit") || content.contains("rate-limit") || content.contains("rate_limit");
        if (!rateLimited) {
            findings.add(gap("AI agent endpoint has no rate limit evidence", "AI_AGENT_POSTURE", Severity.MEDIUM, rel,
                    "Add request rate limiting in front of the agent endpoint to bound abuse/cost"));
        }
        return findings;
    }

    /**
     * Live cluster agent baseline via kubectl DaemonSet/Deployment inventory (not Falcon sensors).
     */
    public List<FindingDraft> analyzeLiveCluster(String context, ProcessRunner processRunner) {
        return analyzeLiveCluster(context, processRunner, null, true, true, true);
    }

    public List<FindingDraft> analyzeLiveCluster(String context, ProcessRunner processRunner,
                                                 AgentPolicyService.AgentCoveragePolicy pack,
                                                 boolean includeAiAgents, boolean checkHealth, boolean checkGaps) {
        List<FindingDraft> findings = new ArrayList<>();
        String loc = context == null || context.isBlank() || "current".equals(context) ? "cluster:current" : "cluster:" + context;
        if (processRunner == null || !processRunner.commandExists("kubectl")) {
            findings.add(gap("kubectl unavailable for live AGENT_GAP", "AGENT_PARTIAL", Severity.INFO, loc,
                    "Install kubectl and configure kubeconfig, or scan a manifests directory"));
            return findings;
        }
        List<String> cmd = new ArrayList<>();
        cmd.add("kubectl");
        if (context != null && !context.isBlank() && !"current".equalsIgnoreCase(context)
                && !context.startsWith("context:")) {
            cmd.add("--context");
            cmd.add(context);
        } else if (context != null && context.startsWith("context:")) {
            cmd.add("--context");
            cmd.add(context.substring("context:".length()));
        }
        cmd.addAll(List.of("get", "daemonsets,deployments", "-A", "-o", "json"));
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 90);
        if (!out.success() || out.stdout() == null || out.stdout().isBlank()) {
            findings.add(gap("Live cluster inventory failed", "AGENT_PARTIAL", Severity.HIGH, loc,
                    out.stderr() == null || out.stderr().isBlank()
                            ? "kubectl get daemonsets,deployments failed"
                            : out.stderr().substring(0, Math.min(200, out.stderr().length()))));
            return findings;
        }
        String json = out.stdout().toLowerCase(Locale.ROOT);
        if (!checkGaps) {
            return findings;
        }
        List<AgentPolicyService.AgentRequirement> requiredAgents = pack != null ? pack.agents() : FALLBACK_AGENTS;
        for (AgentPolicyService.AgentRequirement a : requiredAgents) {
            String id = a.id().toLowerCase(Locale.ROOT);
            if (id.isBlank()) continue;
            String display = a.displayName() == null || a.displayName().isBlank() ? a.id() : a.displayName();
            boolean seen = json.contains("\"" + id + "\"") || json.contains("/" + id) || json.contains(id.replace("-", ""));
            boolean unhealthy = seen && (json.contains("crashloopbackoff")
                    || (json.contains("\"desirednumberunavailable\":") && json.contains(id)));
            Severity missingSeverity = severityOf(a.severityIfMissing(), Severity.HIGH);
            if (!seen) {
                findings.add(gap("Security agent missing: " + display + " (live cluster)", "AGENT_MISSING",
                        missingSeverity, loc, "Deploy " + display + " — required by "
                                + (pack != null ? pack.name() : "production-baseline") + " policy"));
            } else if (checkHealth && unhealthy) {
                findings.add(gap(display + " unhealthy in live cluster", "AGENT_UNHEALTHY", Severity.CRITICAL, loc,
                        "Investigate CrashLoop / unavailable pods for " + display));
            } else {
                findings.add(gap(display + " present (live cluster)", "AGENT_OK", Severity.INFO, loc,
                        "Continue monitoring " + display + " readiness and alert feeds"));
            }
        }
        return findings;
    }

    private static Severity severityOf(String name, Severity fallback) {
        if (name == null || name.isBlank()) return fallback;
        try {
            return Severity.valueOf(name.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }

    private boolean looksLikeK8s(String content) {
        return content.contains("apiversion:")
                && (content.contains("kind: deployment")
                || content.contains("kind: daemonset")
                || content.contains("kind: statefulset")
                || content.contains("kind: namespace")
                || content.contains("kind: pod")
                || content.contains("kind: service"));
    }

    private boolean looksLikeAiAgent(String content) {
        return content.contains("ai.vulnscan.io/agent=true") || content.contains("ai.vulnscan.io/agent: \"true\"")
                || content.contains("ai.vulnscan.io/agent: true");
    }

    private FindingDraft gap(String title, String sub, Severity severity, String location, String remediation) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription("Agent gap/issue analysis (builtin).")
                .setSeverity(severity)
                .setCategory(FindingCategory.AGENT_GAP)
                .setSubCategory(sub)
                .setLocation(location)
                .setRemediation(remediation)
                .setEngineUsed("builtin-agent-gap@0.3")
                .setRawTool("builtin-agent-gap")
                .setFingerprint("agent|" + sub + "|" + title + "|" + location);
    }

    private record AiFileMatch(String rel, String content) {
    }
}
