package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 278 (E2892–E2902). */
@Component
public class EnhancementBatchPhase278Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase278Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(278, 2892, 2902, 822,
                List.of("E2892", "E2893", "E2894", "E2895", "E2896", "E2897", "E2898", "E2899", "E2900", "E2901", "E2902"));
    }
}
