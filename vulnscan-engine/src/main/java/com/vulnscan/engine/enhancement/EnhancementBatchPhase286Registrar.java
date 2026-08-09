package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 286 (E2980–E2990). */
@Component
public class EnhancementBatchPhase286Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase286Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(286, 2980, 2990, 830,
                List.of("E2980", "E2981", "E2982", "E2983", "E2984", "E2985", "E2986", "E2987", "E2988", "E2989", "E2990"));
    }
}
