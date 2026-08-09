package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 87 (E0819–E0829). */
@Component
public class EnhancementBatchPhase87Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase87Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(87, 819, 829, 605,
                List.of("E0819", "E0820", "E0821", "E0822", "E0823", "E0824", "E0825", "E0826", "E0827", "E0828", "E0829"));
    }
}
