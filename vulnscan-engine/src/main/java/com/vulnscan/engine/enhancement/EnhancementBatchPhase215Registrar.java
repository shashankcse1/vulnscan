package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 215 (E2199–E2209). */
@Component
public class EnhancementBatchPhase215Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase215Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(215, 2199, 2209, 759,
                List.of("E2199", "E2200", "E2201", "E2202", "E2203", "E2204", "E2205", "E2206", "E2207", "E2208", "E2209"));
    }
}
