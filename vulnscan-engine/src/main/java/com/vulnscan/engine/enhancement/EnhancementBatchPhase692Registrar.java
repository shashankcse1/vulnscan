package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 692 (E7423–E7433). */
@Component
public class EnhancementBatchPhase692Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase692Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(692, 7423, 7433, 1249,
                List.of("E7423", "E7424", "E7425", "E7426", "E7427", "E7428", "E7429", "E7430", "E7431", "E7432", "E7433"));
    }
}
