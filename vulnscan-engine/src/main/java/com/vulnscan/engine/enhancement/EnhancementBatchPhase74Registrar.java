package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 74 (E0676–E0686). */
@Component
public class EnhancementBatchPhase74Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase74Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(74, 676, 686, 592,
                List.of("E0676", "E0677", "E0678", "E0679", "E0680", "E0681", "E0682", "E0683", "E0684", "E0685", "E0686"));
    }
}
