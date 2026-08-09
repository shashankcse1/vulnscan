package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 48 (E0390–E0400). */
@Component
public class EnhancementBatchPhase48Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase48Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(48, 390, 400, 566,
                List.of("E0390", "E0391", "E0392", "E0393", "E0394", "E0395", "E0396", "E0397", "E0398", "E0399", "E0400"));
    }
}
