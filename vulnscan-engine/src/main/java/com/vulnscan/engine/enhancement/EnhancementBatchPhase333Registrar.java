package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 333 (E3474–E3484). */
@Component
public class EnhancementBatchPhase333Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase333Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(333, 3474, 3484, 890,
                List.of("E3474", "E3475", "E3476", "E3477", "E3478", "E3479", "E3480", "E3481", "E3482", "E3483", "E3484"));
    }
}
