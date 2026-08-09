package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 54 (E0456–E0466). */
@Component
public class EnhancementBatchPhase54Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase54Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(54, 456, 466, 572,
                List.of("E0456", "E0457", "E0458", "E0459", "E0460", "E0461", "E0462", "E0463", "E0464", "E0465", "E0466"));
    }
}
