package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.iast.IastIngestService;
import org.springframework.stereotype.Component;

import java.nio.file.Path;

@Component
public class IastScanner implements VulnerabilityScanner {
    private final IastIngestService iastIngestService;

    public IastScanner(IastIngestService iastIngestService) {
        this.iastIngestService = iastIngestService;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.IAST;
    }

    @Override
    public String name() {
        return "builtin-iast";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        return ScanResult.of(iastIngestService.scanEventsFile(Path.of(request.target())), "builtin-iast@0.1");
    }
}
