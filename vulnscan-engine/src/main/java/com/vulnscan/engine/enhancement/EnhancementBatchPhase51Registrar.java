package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 51 (E0423–E0433). */
@Component
public class EnhancementBatchPhase51Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase51Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(51, 423, 433, 569,
                List.of("E0423", "E0424", "E0425", "E0426", "E0427", "E0428", "E0429", "E0430", "E0431", "E0432", "E0433"));
    }
}
