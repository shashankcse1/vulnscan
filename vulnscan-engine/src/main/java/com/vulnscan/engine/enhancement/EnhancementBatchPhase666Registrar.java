package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 666 (E7137–E7147). */
@Component
public class EnhancementBatchPhase666Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase666Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(666, 7137, 7147, 1223,
                List.of("E7137", "E7138", "E7139", "E7140", "E7141", "E7142", "E7143", "E7144", "E7145", "E7146", "E7147"));
    }
}
