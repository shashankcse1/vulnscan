package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 203 (E2067–E2077). */
@Component
public class EnhancementBatchPhase203Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase203Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(203, 2067, 2077, 747,
                List.of("E2067", "E2068", "E2069", "E2070", "E2071", "E2072", "E2073", "E2074", "E2075", "E2076", "E2077"));
    }
}
