package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.builtin.BuiltinZeroTrustEngine;
import org.springframework.stereotype.Component;

import java.nio.file.Path;

@Component
public class ZeroTrustScanner implements VulnerabilityScanner {

    private final BuiltinZeroTrustEngine engine;

    public ZeroTrustScanner(BuiltinZeroTrustEngine engine) {
        this.engine = engine;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.ZERO_TRUST;
    }

    @Override
    public String name() {
        return "builtin-zero-trust";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        return ScanResult.of(engine.analyze(Path.of(request.target())), "builtin-zero-trust@0.1");
    }
}
