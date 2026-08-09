package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 261 (E2705–E2715). */
@Component
public class EnhancementBatchPhase261Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase261Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(261, 2705, 2715, 805,
                List.of("E2705", "E2706", "E2707", "E2708", "E2709", "E2710", "E2711", "E2712", "E2713", "E2714", "E2715"));
    }
}
