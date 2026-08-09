package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 276 (E2870–E2880). */
@Component
public class EnhancementBatchPhase276Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase276Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(276, 2870, 2880, 820,
                List.of("E2870", "E2871", "E2872", "E2873", "E2874", "E2875", "E2876", "E2877", "E2878", "E2879", "E2880"));
    }
}
