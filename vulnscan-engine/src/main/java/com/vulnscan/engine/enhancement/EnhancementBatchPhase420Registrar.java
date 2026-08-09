package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 420 (E4431–E4441). */
@Component
public class EnhancementBatchPhase420Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase420Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(420, 4431, 4441, 977,
                List.of("E4431", "E4432", "E4433", "E4434", "E4435", "E4436", "E4437", "E4438", "E4439", "E4440", "E4441"));
    }
}
