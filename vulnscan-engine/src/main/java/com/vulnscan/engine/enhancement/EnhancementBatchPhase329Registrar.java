package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 329 (E3430–E3440). */
@Component
public class EnhancementBatchPhase329Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase329Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(329, 3430, 3440, 886,
                List.of("E3430", "E3431", "E3432", "E3433", "E3434", "E3435", "E3436", "E3437", "E3438", "E3439", "E3440"));
    }
}
