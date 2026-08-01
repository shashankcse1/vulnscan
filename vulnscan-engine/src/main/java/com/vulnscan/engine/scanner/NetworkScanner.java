package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.builtin.BuiltinNetworkEngine;
import com.vulnscan.engine.external.NmapRunner;
import com.vulnscan.engine.external.NucleiRunner;
import com.vulnscan.engine.policy.NucleiTemplatesetService;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

@Component
public class NetworkScanner implements VulnerabilityScanner {

    private final BuiltinNetworkEngine network;
    private final NmapRunner nmapRunner;
    private final NucleiRunner nucleiRunner;
    private final NucleiTemplatesetService nucleiTemplatesetService;

    public NetworkScanner(BuiltinNetworkEngine network, NmapRunner nmapRunner, NucleiRunner nucleiRunner,
                          NucleiTemplatesetService nucleiTemplatesetService) {
        this.network = network;
        this.nmapRunner = nmapRunner;
        this.nucleiRunner = nucleiRunner;
        this.nucleiTemplatesetService = nucleiTemplatesetService;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.NETWORK;
    }

    @Override
    public String name() {
        Set<String> parts = new LinkedHashSet<>();
        parts.add("builtin-network");
        if (nmapRunner.available()) parts.add("nmap");
        if (nucleiRunner.available()) parts.add("nuclei");
        return String.join("+", parts);
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        List<FindingDraft> findings = new ArrayList<>();
        findings.addAll(network.scanHost(request.target(), request.option("ports", "")));
        if (request.flag("nmap", true) && nmapRunner.available()) {
            findings.addAll(nmapRunner.scan(request.target(), request.option("ports", "")));
        }
        if (request.flag("nuclei", true) && nucleiRunner.available()) {
            String url = request.target();
            if (!url.startsWith("http://") && !url.startsWith("https://")) {
                url = "https://" + url;
            }
            List<String> args = nucleiTemplatesetService.argsForScan(request.options());
            findings.addAll(nucleiRunner.scan(url, args));
        }
        return ScanResult.of(findings, name() + "@0.2");
    }
}
