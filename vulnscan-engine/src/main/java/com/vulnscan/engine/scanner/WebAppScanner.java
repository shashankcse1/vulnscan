package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.builtin.BuiltinDastEngine;
import com.vulnscan.engine.external.NucleiRunner;
import com.vulnscan.engine.external.ZapRunner;
import com.vulnscan.engine.policy.NucleiTemplatesetService;
import com.vulnscan.engine.policy.ZapPolicyService;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

@Component
public class WebAppScanner implements VulnerabilityScanner {

    private final BuiltinDastEngine dast;
    private final ZapRunner zapRunner;
    private final NucleiRunner nucleiRunner;
    private final NucleiTemplatesetService nucleiTemplatesetService;
    private final ZapPolicyService zapPolicyService;

    public WebAppScanner(BuiltinDastEngine dast, ZapRunner zapRunner, NucleiRunner nucleiRunner,
                         NucleiTemplatesetService nucleiTemplatesetService,
                         ZapPolicyService zapPolicyService) {
        this.dast = dast;
        this.zapRunner = zapRunner;
        this.nucleiRunner = nucleiRunner;
        this.nucleiTemplatesetService = nucleiTemplatesetService;
        this.zapPolicyService = zapPolicyService;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.WEB_APP;
    }

    @Override
    public String name() {
        Set<String> parts = new LinkedHashSet<>();
        if (zapRunner.available()) parts.add("zap");
        if (nucleiRunner.available()) parts.add("nuclei");
        parts.add("builtin-dast");
        return String.join("+", parts);
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        List<FindingDraft> findings = new ArrayList<>();
        if (request.flag("zap", true) && zapRunner.available()) {
            // Wave 75 — options.zapMode / alertThreshold / applicationId → zap-baseline args
            List<String> args = zapPolicyService.argsForScan(request.options());
            findings.addAll(zapRunner.scan(request.target(), args));
        }
        if (request.flag("nuclei", true) && nucleiRunner.available()) {
            // Wave 73 — options.nucleiTags / tags / applicationId → Nuclei CLI args
            List<String> args = nucleiTemplatesetService.argsForScan(request.options());
            findings.addAll(nucleiRunner.scan(request.target(), args));
        }
        findings.addAll(dast.scanUrl(request.target()));
        return ScanResult.of(findings, name() + "@0.3");
    }
}
