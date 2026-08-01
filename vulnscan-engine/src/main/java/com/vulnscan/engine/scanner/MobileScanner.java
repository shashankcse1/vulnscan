package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.builtin.BuiltinMobileEngine;
import org.springframework.stereotype.Component;

import java.nio.file.Path;

@Component
public class MobileScanner implements VulnerabilityScanner {
    private final BuiltinMobileEngine engine;

    public MobileScanner(BuiltinMobileEngine engine) {
        this.engine = engine;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.MOBILE;
    }

    @Override
    public String name() {
        return "builtin-mobile";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        return ScanResult.of(engine.scan(Path.of(request.target())), "builtin-mobile@0.1");
    }
}
