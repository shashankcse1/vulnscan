package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.agent.AgentPolicyService;
import com.vulnscan.engine.builtin.BuiltinAgentGapEngine;
import com.vulnscan.engine.edr.EdrInventoryParser;
import com.vulnscan.engine.external.ProcessRunner;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

@Component
public class AgentGapScanner implements VulnerabilityScanner {

    private final BuiltinAgentGapEngine engine;
    private final EdrInventoryParser edrInventoryParser;
    private final ProcessRunner processRunner;
    private final AgentPolicyService agentPolicyService;

    public AgentGapScanner(BuiltinAgentGapEngine engine,
                           EdrInventoryParser edrInventoryParser,
                           ProcessRunner processRunner,
                           AgentPolicyService agentPolicyService) {
        this.engine = engine;
        this.edrInventoryParser = edrInventoryParser;
        this.processRunner = processRunner;
        this.agentPolicyService = agentPolicyService;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.AGENT_GAP;
    }

    @Override
    public String name() {
        return processRunner.commandExists("kubectl")
                ? "builtin-agent-gap+kubectl+edr"
                : "builtin-agent-gap+edr";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        String target = request.target() == null ? "" : request.target().trim();
        List<FindingDraft> findings = new ArrayList<>();
        String format = request.option("format", "");

        String policyPackName = request.option("policyPack", agentPolicyService.defaultPack());
        boolean includeAiAgents = request.flag("includeAiAgents", true);
        boolean checkHealth = request.flag("checkHealth", true);
        boolean checkGaps = request.flag("checkGaps", true);
        AgentPolicyService.AgentCoveragePolicy pack = agentPolicyService.loadPack(policyPackName).orElse(null);

        if (isLiveClusterTarget(target)) {
            String context = "current".equalsIgnoreCase(target) || target.isBlank()
                    ? request.option("context", "current")
                    : target.startsWith("k8s:") ? target.substring(4) : target;
            findings.addAll(engine.analyzeLiveCluster(context, processRunner, pack, includeAiAgents, checkHealth, checkGaps));
            return ScanResult.of(findings, name() + "@0.4");
        }

        Path root = Path.of(target);
        boolean edrJson = Files.isRegularFile(root)
                && (root.toString().endsWith(".json")
                || "crowdstrike".equalsIgnoreCase(format)
                || "defender".equalsIgnoreCase(format)
                || "xdr".equalsIgnoreCase(format)
                || request.flag("edr", false));
        if (edrJson && Files.isRegularFile(root)) {
            findings.addAll(edrInventoryParser.parseFile(root, format.isBlank() ? "auto" : format));
        } else {
            boolean requireBaseline = request.flag("requireBaselineAgents", false);
            findings.addAll(engine.analyze(target, root, requireBaseline, pack, includeAiAgents, checkHealth, checkGaps));
            Path edrFile = root.resolve(request.option("edrInventory", "edr-inventory.json"));
            if (Files.isRegularFile(edrFile)) {
                findings.addAll(edrInventoryParser.parseFile(edrFile, format.isBlank() ? "auto" : format));
            }
        }
        return ScanResult.of(findings, name() + "@0.4");
    }

    private static boolean isLiveClusterTarget(String target) {
        if (target == null || target.isBlank()) return false;
        String t = target.toLowerCase(Locale.ROOT);
        return t.equals("current") || t.equals("cluster") || t.startsWith("k8s:")
                || t.equals("live") || t.startsWith("context:");
    }
}
