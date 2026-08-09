package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 257 (E2661–E2671). */
@Component
public class EnhancementBatchPhase257Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase257Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(257, 2661, 2671, 801,
                List.of("E2661", "E2662", "E2663", "E2664", "E2665", "E2666", "E2667", "E2668", "E2669", "E2670", "E2671"));
    }
}
