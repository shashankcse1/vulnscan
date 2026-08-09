package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 45 (E0357–E0367). */
@Component
public class EnhancementBatchPhase45Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase45Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(45, 357, 367, 563,
                List.of("E0357", "E0358", "E0359", "E0360", "E0361", "E0362", "E0363", "E0364", "E0365", "E0366", "E0367"));
    }
}
