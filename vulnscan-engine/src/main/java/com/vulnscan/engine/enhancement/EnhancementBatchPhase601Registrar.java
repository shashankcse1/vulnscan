package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 601 (E6422–E6432). */
@Component
public class EnhancementBatchPhase601Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase601Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(601, 6422, 6432, 1158,
                List.of("E6422", "E6423", "E6424", "E6425", "E6426", "E6427", "E6428", "E6429", "E6430", "E6431", "E6432"));
    }
}
