package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 240 (E2474–E2484). */
@Component
public class EnhancementBatchPhase240Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase240Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(240, 2474, 2484, 784,
                List.of("E2474", "E2475", "E2476", "E2477", "E2478", "E2479", "E2480", "E2481", "E2482", "E2483", "E2484"));
    }
}
