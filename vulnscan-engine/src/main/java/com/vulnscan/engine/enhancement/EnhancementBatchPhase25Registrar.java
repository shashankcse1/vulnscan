package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 25 (E0137–E0147). */
@Component
public class EnhancementBatchPhase25Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase25Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(25, 137, 147, 543,
                List.of("E0137", "E0138", "E0139", "E0140", "E0141", "E0142", "E0143", "E0144", "E0145", "E0146", "E0147"));
    }
}
