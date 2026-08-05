package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.builtin.BuiltinIacEngine;
import com.vulnscan.engine.cnapp.K8sRbacInventoryService;
import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.external.KubeBenchRunner;
import com.vulnscan.engine.external.KubeHunterRunner;
import com.vulnscan.engine.external.ProcessRunner;
import com.vulnscan.engine.external.TrivyJsonParser;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

@Component
public class KubernetesScanner implements VulnerabilityScanner {

    private final BuiltinIacEngine iac;
    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final TrivyJsonParser trivyJsonParser;
    private final K8sRbacInventoryService rbacInventoryService;
    private final KubeBenchRunner kubeBenchRunner;
    private final KubeHunterRunner kubeHunterRunner;

    public KubernetesScanner(BuiltinIacEngine iac,
                             ProcessRunner processRunner,
                             VulnScanProperties properties,
                             TrivyJsonParser trivyJsonParser,
                             K8sRbacInventoryService rbacInventoryService,
                             KubeBenchRunner kubeBenchRunner,
                             KubeHunterRunner kubeHunterRunner) {
        this.iac = iac;
        this.processRunner = processRunner;
        this.properties = properties;
        this.trivyJsonParser = trivyJsonParser;
        this.rbacInventoryService = rbacInventoryService;
        this.kubeBenchRunner = kubeBenchRunner;
        this.kubeHunterRunner = kubeHunterRunner;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.KUBERNETES;
    }

    @Override
    public String name() {
        if (kubeBenchRunner.available()) return "kube-bench+trivy-k8s";
        if (processRunner.commandExists(properties.getTools().getTrivyPath())) {
            return "trivy-k8s";
        }
        if (processRunner.commandExists("kubectl")) {
            return "kubectl+builtin-k8s";
        }
        return "builtin-k8s";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        Path asPath = Path.of(request.target());
        if (Files.exists(asPath)) {
            return ScanResult.of(iac.scanPath(asPath), "builtin-k8s@0.1");
        }

        List<FindingDraft> findings = new ArrayList<>();
        String engine = "builtin-k8s@0.1";
        boolean preferBench = !"false".equalsIgnoreCase(request.option("kubeBench", "true"));
        if (preferBench && kubeBenchRunner.available()) {
            String benchmark = request.option("kubeBenchBenchmark", null);
            if (benchmark == null || benchmark.isBlank()) {
                benchmark = request.option("benchmark", null);
            }
            List<FindingDraft> cis = kubeBenchRunner.scanCluster(benchmark);
            if (!cis.isEmpty()) {
                findings.addAll(cis);
                engine = "kube-bench";
            }
        }
        // kube-hunter is opt-in (noisy network probes); Wave 118: kubeHunterActive → --active
        if ("true".equalsIgnoreCase(request.option("kubeHunter", "false")) && kubeHunterRunner.available()) {
            boolean active = "true".equalsIgnoreCase(request.option("kubeHunterActive", "false"))
                    || "true".equalsIgnoreCase(request.option("active", "false"));
            List<FindingDraft> hunt = kubeHunterRunner.scanRemote(active);
            if (!hunt.isEmpty()) {
                findings.addAll(hunt);
                engine = engine.contains("kube-bench") ? "kube-bench+kube-hunter" : "kube-hunter";
            }
        }

        String trivy = properties.getTools().getTrivyPath();
        if (processRunner.commandExists(trivy)) {
            String namespace = request.option("namespace", "");
            List<String> cmd = new ArrayList<>();
            cmd.add(trivy);
            cmd.add("k8s");
            cmd.add("--quiet");
            cmd.add("--format");
            cmd.add("json");
            if (!namespace.isBlank()) {
                cmd.add("--namespace");
                cmd.add(namespace);
            }
            cmd.add("cluster");
            ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 300);
            List<FindingDraft> parsed = trivyJsonParser.parseImageOrFsReport(out.stdout(), "trivy-k8s");
            if (!parsed.isEmpty()) {
                findings.addAll(parsed);
                engine = findings.stream().anyMatch(f -> "kube-bench".equals(f.getRawTool()))
                        ? "kube-bench+trivy-k8s" : "trivy-k8s";
                return ScanResult.of(findings, engine);
            }
        }

        if (!findings.isEmpty()) {
            return ScanResult.of(findings, engine);
        }

        if (processRunner.commandExists("kubectl")) {
            return ScanResult.of(scanWithKubectl(request), "kubectl+builtin-k8s@0.1");
        }

        return ScanResult.of(List.of(new FindingDraft()
                .setTitle("Kubernetes live scan unavailable")
                .setDescription("Target is not a local manifest path, and neither kube-bench, trivy k8s, nor kubectl is available.")
                .setSeverity(Severity.HIGH)
                .setCategory(FindingCategory.INFO)
                .setLocation(request.target())
                .setRemediation("Provide a manifests directory path, or install kube-bench/kubectl/trivy with cluster access.")
                .setEngineUsed("builtin-k8s@0.1")
                .setRawTool("builtin-k8s")
                .setFingerprint("k8s|unavailable|" + request.target())), "builtin-k8s@0.1");
    }

    private List<FindingDraft> scanWithKubectl(ScanRequest request) {
        List<FindingDraft> findings = new ArrayList<>();
        String context = "current".equals(request.target()) ? "" : request.target();
        List<String> getPods = new ArrayList<>();
        getPods.add("kubectl");
        if (!context.isBlank()) {
            getPods.add("--context");
            getPods.add(context);
        }
        getPods.add("get");
        getPods.add("pods");
        getPods.add("-A");
        getPods.add("-o");
        getPods.add("json");

        ProcessRunner.ProcessOutcome pods = processRunner.run(getPods, 120);
        if (!pods.success()) {
            findings.add(new FindingDraft()
                    .setTitle("kubectl cluster access failed")
                    .setDescription(truncate(pods.stderr(), 500))
                    .setSeverity(Severity.HIGH)
                    .setCategory(FindingCategory.INFO)
                    .setLocation(request.target())
                    .setRemediation("Fix kubeconfig/credentials and retry.")
                    .setEngineUsed("kubectl+builtin-k8s@0.1")
                    .setRawTool("kubectl")
                    .setFingerprint("k8s|kubectl-failed|" + request.target()));
            return findings;
        }

        String json = pods.stdout();
        if (json.contains("\"privileged\": true")) {
            findings.add(finding("Privileged pod(s) present in cluster", Severity.CRITICAL,
                    "CIS-5.2.1", "Remove privileged securityContext"));
        }
        if (json.contains("\"hostNetwork\": true")) {
            findings.add(finding("hostNetwork pod(s) present in cluster", Severity.HIGH,
                    "CIS-5.2.4", "Disable hostNetwork unless required"));
        }
        if (json.contains("\"hostPID\": true")) {
            findings.add(finding("hostPID pod(s) present in cluster", Severity.HIGH,
                    "CIS-5.2.2", "Disable hostPID"));
        }
        if (json.contains("CrashLoopBackOff")) {
            findings.add(finding("CrashLoopBackOff workloads detected", Severity.HIGH,
                    "OPS-HEALTH", "Investigate failing pods (agent/workload health)"));
        }
        findings.addAll(rbacInventoryService.assess(context.isBlank() ? "current" : context));
        if (findings.isEmpty()) {
            findings.add(new FindingDraft()
                    .setTitle("kubectl inventory completed — no high-risk markers matched")
                    .setDescription("Live pod inventory + RBAC assessment retrieved successfully.")
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setEngineUsed("kubectl+builtin-k8s@0.2")
                    .setRawTool("kubectl"));
        }
        return findings;
    }

    private FindingDraft finding(String title, Severity severity, String tag, String remediation) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription("Derived from live kubectl pod inventory.")
                .setSeverity(severity)
                .setCategory(FindingCategory.MISCONFIG)
                .setComplianceTags(tag)
                .setRemediation(remediation)
                .setEngineUsed("kubectl+builtin-k8s@0.1")
                .setRawTool("kubectl")
                .setFingerprint("k8s|" + tag + "|" + title);
    }

    private String truncate(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() <= max ? value : value.substring(0, max) + "…";
    }
}
