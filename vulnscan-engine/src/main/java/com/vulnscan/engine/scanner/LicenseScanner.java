package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.builtin.BuiltinLicenseEngine;
import org.springframework.stereotype.Component;

import java.nio.file.Path;

@Component
public class LicenseScanner implements VulnerabilityScanner {

    private final BuiltinLicenseEngine license;

    public LicenseScanner(BuiltinLicenseEngine license) {
        this.license = license;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.LICENSE;
    }

    @Override
    public String name() {
        return "builtin-license";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        return ScanResult.of(license.scanPath(Path.of(request.target())), "builtin-license@0.1");
    }
}
