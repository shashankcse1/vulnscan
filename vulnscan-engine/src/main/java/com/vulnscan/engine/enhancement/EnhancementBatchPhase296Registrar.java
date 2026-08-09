package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 296 (E3067–E3077). */
@Component
public class EnhancementBatchPhase296Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase296Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(296, 3067, 3077, 853,
                List.of("E3067", "E3068", "E3069", "E3070", "E3071", "E3072", "E3073", "E3074", "E3075", "E3076", "E3077"));
    }
}
