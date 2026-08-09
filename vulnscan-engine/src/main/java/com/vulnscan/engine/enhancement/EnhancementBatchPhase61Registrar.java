package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 61 (E0533–E0543). */
@Component
public class EnhancementBatchPhase61Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase61Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(61, 533, 543, 579,
                List.of("E0533", "E0534", "E0535", "E0536", "E0537", "E0538", "E0539", "E0540", "E0541", "E0542", "E0543"));
    }
}
