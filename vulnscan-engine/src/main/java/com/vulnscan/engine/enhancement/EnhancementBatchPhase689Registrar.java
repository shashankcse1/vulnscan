package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 689 (E7390–E7400). */
@Component
public class EnhancementBatchPhase689Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase689Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(689, 7390, 7400, 1246,
                List.of("E7390", "E7391", "E7392", "E7393", "E7394", "E7395", "E7396", "E7397", "E7398", "E7399", "E7400"));
    }
}
