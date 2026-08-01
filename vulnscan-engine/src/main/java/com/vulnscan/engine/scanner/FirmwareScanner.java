package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.builtin.BuiltinFirmwareEngine;
import org.springframework.stereotype.Component;

import java.nio.file.Path;

@Component
public class FirmwareScanner implements VulnerabilityScanner {
    private final BuiltinFirmwareEngine engine;

    public FirmwareScanner(BuiltinFirmwareEngine engine) {
        this.engine = engine;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.FIRMWARE;
    }

    @Override
    public String name() {
        return "builtin-firmware";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        return ScanResult.of(engine.scan(Path.of(request.target())), "builtin-firmware@0.1");
    }
}
