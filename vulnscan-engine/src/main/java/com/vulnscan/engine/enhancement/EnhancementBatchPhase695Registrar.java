package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 695 (E7456–E7466). */
@Component
public class EnhancementBatchPhase695Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase695Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(695, 7456, 7466, 1252,
                List.of("E7456", "E7457", "E7458", "E7459", "E7460", "E7461", "E7462", "E7463", "E7464", "E7465", "E7466"));
    }
}
