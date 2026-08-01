package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.ciem.CiemService;
import org.springframework.stereotype.Component;

@Component
public class CiemScanner implements VulnerabilityScanner {

    private final CiemService ciemService;

    public CiemScanner(CiemService ciemService) {
        this.ciemService = ciemService;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.CIEM;
    }

    @Override
    public String name() {
        return "builtin-ciem";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        return ScanResult.of(
                ciemService.assess(request.target(), request.option("profile", "")),
                "builtin-ciem@0.1");
    }
}
