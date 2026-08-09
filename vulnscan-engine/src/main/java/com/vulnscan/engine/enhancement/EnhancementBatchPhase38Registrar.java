package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 38 (E0280–E0290). */
@Component
public class EnhancementBatchPhase38Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase38Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(38, 280, 290, 556,
                List.of("E0280", "E0281", "E0282", "E0283", "E0284", "E0285", "E0286", "E0287", "E0288", "E0289", "E0290"));
    }
}
