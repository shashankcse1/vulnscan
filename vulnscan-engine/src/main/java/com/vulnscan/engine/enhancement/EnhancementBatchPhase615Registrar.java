package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 615 (E6576–E6586). */
@Component
public class EnhancementBatchPhase615Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase615Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(615, 6576, 6586, 1172,
                List.of("E6576", "E6577", "E6578", "E6579", "E6580", "E6581", "E6582", "E6583", "E6584", "E6585", "E6586"));
    }
}
