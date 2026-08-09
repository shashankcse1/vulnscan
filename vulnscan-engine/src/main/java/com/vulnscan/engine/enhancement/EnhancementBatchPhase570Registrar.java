package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 570 (E6081–E6091). */
@Component
public class EnhancementBatchPhase570Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase570Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(570, 6081, 6091, 1127,
                List.of("E6081", "E6082", "E6083", "E6084", "E6085", "E6086", "E6087", "E6088", "E6089", "E6090", "E6091"));
    }
}
