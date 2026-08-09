package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 63 (E0555–E0565). */
@Component
public class EnhancementBatchPhase63Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase63Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(63, 555, 565, 581,
                List.of("E0555", "E0556", "E0557", "E0558", "E0559", "E0560", "E0561", "E0562", "E0563", "E0564", "E0565"));
    }
}
