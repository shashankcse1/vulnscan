package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 546 (E5817–E5827). */
@Component
public class EnhancementBatchPhase546Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase546Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(546, 5817, 5827, 1103,
                List.of("E5817", "E5818", "E5819", "E5820", "E5821", "E5822", "E5823", "E5824", "E5825", "E5826", "E5827"));
    }
}
