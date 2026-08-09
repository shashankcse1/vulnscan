package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 246 (E2540–E2550). */
@Component
public class EnhancementBatchPhase246Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase246Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(246, 2540, 2550, 790,
                List.of("E2540", "E2541", "E2542", "E2543", "E2544", "E2545", "E2546", "E2547", "E2548", "E2549", "E2550"));
    }
}
