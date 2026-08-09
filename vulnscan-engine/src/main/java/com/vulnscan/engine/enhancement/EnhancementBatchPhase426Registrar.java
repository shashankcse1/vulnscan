package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 426 (E4497–E4507). */
@Component
public class EnhancementBatchPhase426Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase426Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(426, 4497, 4507, 983,
                List.of("E4497", "E4498", "E4499", "E4500", "E4501", "E4502", "E4503", "E4504", "E4505", "E4506", "E4507"));
    }
}
