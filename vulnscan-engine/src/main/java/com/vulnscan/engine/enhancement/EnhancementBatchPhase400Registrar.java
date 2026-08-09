package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 400 (E4211–E4221). */
@Component
public class EnhancementBatchPhase400Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase400Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(400, 4211, 4221, 957,
                List.of("E4211", "E4212", "E4213", "E4214", "E4215", "E4216", "E4217", "E4218", "E4219", "E4220", "E4221"));
    }
}
