package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.cnapp.DspmService;
import org.springframework.stereotype.Component;

@Component
public class DspmScanner implements VulnerabilityScanner {

    private final DspmService dspmService;

    public DspmScanner(DspmService dspmService) {
        this.dspmService = dspmService;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.DSPM;
    }

    @Override
    public String name() {
        return "builtin-dspm";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        return ScanResult.of(dspmService.assess(request.target()), "builtin-dspm@0.1");
    }
}
